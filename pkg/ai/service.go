package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"siemlite/pkg/integrations"
	"siemlite/pkg/secret"
)

// Where the model runs.
const (
	ProviderLocal = "local"      // Ollama, on this server
	ProviderCloud = "openrouter" // OpenRouter, in the cloud
)

// RecommendedCloud are OpenRouter's always-current names for small, fast,
// inexpensive models that answer in a given JSON shape. The first is the default.
var RecommendedCloud = []string{"~anthropic/claude-haiku-latest", "~google/gemini-flash-latest", "~openai/gpt-mini-latest", "~deepseek/deepseek-flash-latest"}

const settingKey = "ai"

// Settings are the AI Parsers settings, without API keys. Provider is
// ProviderLocal or a cloud service's ID; CloudModel is the model for that
// service (each service's choice is kept).
type Settings struct {
	Provider   string `json:"provider"`
	OllamaURL  string `json:"ollama_url"`
	LocalModel string `json:"local_model"`
	CloudModel string `json:"cloud_model"`
	// SendAddresses sends IP, email and MAC addresses and host names to a
	// cloud model as they are. Off (the default, and when left out) replaces them first.
	SendAddresses bool `json:"send_addresses"`
	// AllowFree lets OpenRouter's free models (IDs ending ":free") be used. The companies that run
	// them may keep and train on what they are sent, so SIEMLite's usual refusal of those is lifted
	// for them only. Off by default.
	AllowFree bool `json:"allow_free_models"`
}

type stored struct {
	Settings
	Key      string            `json:"key,omitempty"`    // sealed; OpenRouter's, before v0.22 (moved to Keys)
	Keys     map[string]string `json:"keys,omitempty"`   // cloud service -> sealed API key
	Models   map[string]string `json:"models,omitempty"` // cloud service -> chosen model
	Disabled bool              `json:"disabled,omitempty"`
}

// normalize moves settings saved before v0.22 into the per-service maps,
// and sets CloudModel to the chosen service's model.
func (st *stored) normalize() {
	if st.Keys == nil {
		st.Keys = map[string]string{}
	}
	if st.Models == nil {
		st.Models = map[string]string{}
	}
	if st.Key != "" {
		if st.Keys[ProviderCloud] == "" {
			st.Keys[ProviderCloud] = st.Key
		}
		st.Key = ""
	}
	if IsCloud(st.Provider) {
		if st.Models[st.Provider] == "" && st.CloudModel != "" {
			st.Models[st.Provider] = st.CloudModel
		}
		st.CloudModel = st.Models[st.Provider]
	}
}

func (st stored) copyMaps() stored {
	keys, models := map[string]string{}, map[string]string{}
	for k, v := range st.Keys {
		keys[k] = v
	}
	for k, v := range st.Models {
		models[k] = v
	}
	st.Keys, st.Models = keys, models
	return st
}

// Defaults come from the command line (-ai-url, -ai-model). With a URL they
// are the settings until the page saves its own, so existing setups keep working.
type Defaults struct {
	OllamaURL string
	Model     string
}

// Store keeps settings (storage.Repository).
type Store interface {
	Setting(ctx context.Context, key, def string) (string, error)
	SetSetting(ctx context.Context, key, value string) error
}

// InputError is a mistake in what was entered, worded for the person.
type InputError = integrations.InputError

var (
	// ErrOff means AI Parsers is turned off or not set up.
	ErrOff = errors.New("AI Parsers is off")
	// ErrNotReady means the local model is still downloading or Ollama can't be reached.
	ErrNotReady = errors.New("the AI model isn't ready yet")
)

// PullStatus is a model download in progress, or the last one.
type PullStatus struct {
	Model     string `json:"model"`
	Status    string `json:"status"`
	Completed int64  `json:"completed"`
	Total     int64  `json:"total"`
	Error     string `json:"error,omitempty"`
	Running   bool   `json:"running"`
}

// PullProgress returns the model download in progress, if there is one.
func (s *Service) PullProgress() (PullStatus, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pull == nil || !s.pull.Running {
		return PullStatus{}, false
	}
	return *s.pull, true
}

// Service is the AI Parsers integration.
type Service struct {
	// OpenRouterURL is OpenRouter's API, and CloudURLs the other services'
	// (by ID); tests point them elsewhere.
	OpenRouterURL string
	CloudURLs     map[string]string

	store Store
	box   *secret.Box
	def   Defaults
	log   *slog.Logger
	http  *http.Client
	wake  chan struct{}

	// Runs records what workers did (and budgets read it); Scrambles keeps the stand-in map.
	// Without them nothing is recorded and scrambling forgets after each request.
	Runs      RunStore
	Scrambles ScrambleStore
	// Facts describes a real IP address for a model that only sees its stand-in: inside or
	// outside the network, country, network, threat lists. Never the address itself.
	Facts func(ctx context.Context, ip string) string
	// OnBudget is told when a budget passes 80% (out false) or runs out (out true), once a period.
	OnBudget func(ctx context.Context, msg string, out bool)

	mu           sync.Mutex
	agMu         sync.Mutex // one change to the settings at a time
	cur          stored     // as last loaded or saved
	loaded       bool
	ag           agentsCfg
	agentsLoaded bool
	salt         []byte
	hw           Hardware
	ready        map[string]bool // "url|model" known to be downloaded
	pull         *PullStatus
	pullKey      string
	pullCancel   context.CancelFunc
	cloud        []CloudModel
	cloudAt      time.Time
}

// NewService returns the integration. box seals the OpenRouter key.
func NewService(store Store, box *secret.Box, def Defaults, log *slog.Logger) *Service {
	if log == nil {
		log = slog.Default()
	}
	if def.Model == "" {
		def.Model = DefaultModel
	}
	return &Service{OpenRouterURL: DefaultOpenRouter, store: store, box: box, def: def, log: log,
		http: &http.Client{Timeout: 3 * time.Minute}, wake: make(chan struct{}, 1), hw: DetectHardware(), ready: map[string]bool{}}
}

func (s *Service) load(ctx context.Context) (stored, error) {
	raw, err := s.store.Setting(ctx, settingKey, "")
	if err != nil {
		return stored{}, err
	}
	var st stored
	switch {
	case raw != "":
		if err := json.Unmarshal([]byte(raw), &st); err != nil {
			return stored{}, fmt.Errorf("saved AI Parsers settings are damaged: %w", err)
		}
	case s.def.OllamaURL != "":
		st.Settings = Settings{Provider: ProviderLocal, OllamaURL: s.def.OllamaURL, LocalModel: s.def.Model}
	}
	st.normalize()
	s.mu.Lock()
	s.cur, s.loaded = st, true
	s.mu.Unlock()
	return st, nil
}

func (s *Service) current(ctx context.Context) (stored, error) {
	s.mu.Lock()
	st, ok := s.cur, s.loaded
	s.mu.Unlock()
	if ok {
		return st, nil
	}
	return s.load(ctx)
}

func configured(st stored) bool {
	switch st.Provider {
	case ProviderLocal:
		return st.OllamaURL != "" && st.LocalModel != ""
	}
	if IsCloud(st.Provider) {
		return st.Keys[st.Provider] != "" && st.Models[st.Provider] != ""
	}
	return false
}

func (s *Service) model(st stored) string {
	if IsCloud(st.Provider) {
		return st.Models[st.Provider]
	}
	return st.LocalModel
}

// baseURL is where a cloud service's API is; tests point it elsewhere.
func (s *Service) baseURL(svc CloudService) string {
	if svc.ID == ProviderCloud && s.OpenRouterURL != "" {
		return s.OpenRouterURL
	}
	if u := s.CloudURLs[svc.ID]; u != "" {
		return u
	}
	return svc.base
}

// cloudChatter is the model a cloud service runs, with the given key, model and thinking level.
func (s *Service) cloudChatter(svc CloudService, key, model, thinking string, allowFree bool) chatter {
	base := s.baseURL(svc)
	switch svc.ID {
	case ProviderCloud:
		return &openRouter{base: base, key: key, model: model, http: s.http, thinking: thinking, allowFree: allowFree}
	case ProviderAnthropic:
		return &anthropic{base: base, key: key, model: model, http: s.http, thinking: thinking}
	case ProviderGoogle:
		return &gemini{base: base, key: key, model: model, http: s.http, thinking: thinking}
	default: // OpenAI and NVIDIA
		return &openAICompat{service: svc.Name, base: base, key: key, model: model, http: s.http, thinking: thinking}
	}
}

// defaultOllamaURL is where Ollama usually is: the compose service, or this machine.
func defaultOllamaURL() string {
	for _, f := range []string{"/.dockerenv", "/run/.containerenv"} {
		if fileExists(f) {
			return "http://ollama:11434"
		}
	}
	return "http://localhost:11434"
}

// --- What the page shows ---

// OllamaState is what Ollama reported just now.
type OllamaState struct {
	Reachable bool         `json:"reachable"`
	Error     string       `json:"error,omitempty"`
	Installed []LocalModel `json:"installed"`
}

// View is the AI Parsers settings as they were before the Agents page: the parser-drafting
// task's worker and the services' settings. It's kept for the old API, and the Agents page reads
// the parts about services (Ollama, hardware, the catalog) from it. Keys are never included.
type View struct {
	Settings
	Configured     bool      `json:"configured"`
	Enabled        bool      `json:"enabled"`
	Ready          bool      `json:"ready"`
	HasKey         bool      `json:"has_key"`
	KeyUnreadable  bool      `json:"key_unreadable,omitempty"`
	Hardware       Hardware  `json:"hardware"`
	Recommended    string    `json:"recommended"`
	Catalog        []Catalog `json:"catalog"`
	CloudSuggested []string  `json:"cloud_recommended"`
	// Services are the cloud services; HasKeys and Models what is saved for each.
	Services []CloudService    `json:"services"`
	HasKeys  map[string]bool   `json:"has_keys"`
	Models   map[string]string `json:"models"`
	Ollama   *OllamaState      `json:"ollama,omitempty"`
	Pull     *PullStatus       `json:"pull,omitempty"`
}

// Get returns the settings, with Ollama's state when a model runs on this server.
func (s *Service) Get(ctx context.Context) (View, error) {
	st, err := s.load(ctx)
	if err != nil {
		return View{}, err
	}
	c, err := s.agents(ctx)
	if err != nil {
		return View{}, err
	}
	w, hasWorker := c.taskWorker(TaskParser)
	v := View{Settings: st.Settings, Catalog: LocalCatalog, CloudSuggested: RecommendedCloud,
		Services: CloudServices, HasKeys: map[string]bool{}, Models: map[string]string{}}
	if hasWorker {
		v.Provider, v.SendAddresses = w.Provider, !w.Scramble
		if IsCloud(w.Provider) {
			v.CloudModel = w.Model
		} else {
			v.LocalModel = w.Model
		}
	}
	v.Configured = hasWorker && workerConfigured(st, w)
	v.Enabled = v.Configured && c.Tasks[TaskParser].Enabled
	for id, k := range st.Keys {
		v.HasKeys[id] = k != ""
	}
	for id, m := range st.Models {
		v.Models[id] = m
	}
	if k := st.Keys[v.Provider]; k != "" {
		v.HasKey = true
		if _, err := s.box.Open(k); err != nil {
			v.KeyUnreadable = true
		}
	}
	if v.OllamaURL == "" {
		v.OllamaURL = s.def.OllamaURL
		if v.OllamaURL == "" {
			v.OllamaURL = defaultOllamaURL()
		}
	}
	if v.CloudModel == "" && v.Provider == "" {
		v.CloudModel = RecommendedCloud[0]
	}
	local := !IsCloud(v.Provider)
	for _, x := range c.Workers {
		local = local || x.Provider == ProviderLocal
	}
	if local && CheckOllamaURL(v.OllamaURL) == nil {
		o := newOllama(v.OllamaURL, "")
		qctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		models, err := o.models(qctx)
		gpu := err == nil && o.usingGPU(qctx)
		cancel()
		ost := &OllamaState{Reachable: err == nil, Installed: models}
		if err != nil {
			ost.Error = shortErr(err)
		}
		v.Ollama = ost
		if gpu {
			s.mu.Lock()
			s.hw.GPU = true
			s.mu.Unlock()
		}
	}
	s.mu.Lock()
	v.Hardware = s.hw
	if s.pull != nil {
		p := *s.pull
		v.Pull = &p
	}
	v.Ready = v.Enabled && s.readyLocked(st, w)
	s.mu.Unlock()
	v.Recommended = Recommend(v.Hardware)
	if v.LocalModel == "" {
		v.LocalModel = v.Recommended
	}
	return v, nil
}

// readyLocked reports whether a worker can be asked now: a cloud worker with a key, or a local
// one whose model is downloaded. s.mu is held.
func (s *Service) readyLocked(st stored, w Worker) bool {
	if IsCloud(w.Provider) {
		return st.Keys[w.Provider] != ""
	}
	if w.Provider == ProviderLocal {
		return s.ready[st.OllamaURL+"|"+w.Model]
	}
	return false
}

// WorkerReady reports whether a worker can be asked now.
func (s *Service) WorkerReady(ctx context.Context, w Worker) bool {
	st, err := s.current(ctx)
	if err != nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return workerConfigured(st, w) && s.readyLocked(st, w)
}

func shortErr(err error) string {
	m := err.Error()
	if i := strings.LastIndex(m, ": "); i >= 0 && strings.Contains(m, "dial") {
		m = m[i+2:]
	}
	return m
}

// --- Saving ---

var (
	localModelRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,99}$`)
	cloudModelRe = regexp.MustCompile(`^~?[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,119}$`)
)

// Save stores the settings the way the AI Parsers card did: the services' settings, and the
// model as the parser-drafting task's worker (made, as "Default", if there's none). key is for
// the cloud service keyFor (the chosen provider when empty): nil keeps the saved key, "" removes it.
func (s *Service) Save(ctx context.Context, in Settings, keyFor string, key *string) error {
	in.OllamaURL = strings.TrimRight(strings.TrimSpace(in.OllamaURL), "/")
	in.LocalModel, in.CloudModel = strings.TrimSpace(in.LocalModel), strings.TrimSpace(in.CloudModel)
	if _, err := s.agents(ctx); err != nil { // made from the old settings first, if they're new
		return err
	}
	old, err := s.load(ctx)
	if err != nil {
		return err
	}
	next := old.copyMaps()
	next.Settings = in
	if keyFor == "" {
		keyFor = in.Provider
	}
	if key != nil {
		svc, ok := cloudService(keyFor)
		if !ok {
			return InputError("Choose which cloud service the API key is for.")
		}
		k := strings.TrimSpace(*key)
		switch {
		case k == "":
			delete(next.Keys, keyFor)
		case len(k) > 512 || strings.ContainsAny(k, " \t\r\n"):
			return InputError("That doesn't look like a " + svc.Name + " API key.")
		default:
			if next.Keys[keyFor], err = s.box.Seal(k); err != nil {
				return err
			}
		}
	}
	model := in.LocalModel
	switch {
	case in.Provider == ProviderLocal:
		if err := CheckOllamaURL(in.OllamaURL); err != nil {
			return InputError(capitalize(err.Error()) + ".")
		}
		if !localModelRe.MatchString(in.LocalModel) {
			return InputError("Choose a model, or enter an Ollama model name such as qwen2.5-coder:3b.")
		}
	case IsCloud(in.Provider):
		svc, _ := cloudService(in.Provider)
		if !cloudModelRe.MatchString(in.CloudModel) {
			return InputError("Choose a " + svc.Name + " model, or enter its model ID.")
		}
		if next.Keys[in.Provider] == "" {
			return InputError("Enter your " + svc.Name + " API key (from " + strings.TrimPrefix(svc.KeyURL, "https://") + ").")
		}
		next.Models[in.Provider] = in.CloudModel
		model = in.CloudModel
	default:
		return InputError("Choose where the model runs: on this server, or with a cloud service.")
	}
	b, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if err := s.store.SetSetting(ctx, settingKey, string(b)); err != nil {
		return err
	}
	next.normalize()
	s.mu.Lock()
	s.cur, s.loaded = next, true
	s.mu.Unlock()
	_, err = s.updateAgents(ctx, func(c *agentsCfg) error {
		w, ok := c.taskWorker(TaskParser)
		if !ok {
			c.NextWorker++
			w = Worker{ID: c.NextWorker, Name: freeName(*c, "Default"), Thinking: "off"}
			c.Workers = append(c.Workers, w)
		}
		w.Provider, w.Model, w.Scramble = in.Provider, model, IsCloud(in.Provider) && !in.SendAddresses
		for i := range c.Workers {
			if c.Workers[i].ID == w.ID {
				c.Workers[i] = w
			}
		}
		// The old card chose the model for parser drafting and alert suggestions (which used
		// it); the explainer is left to the Agents page.
		for _, id := range []string{TaskParser, TaskAlerts} {
			if ts := c.Tasks[id]; ts.Worker == 0 {
				if _, had := c.Tasks[id]; !had || id == TaskParser {
					ts.Enabled = true
				}
				ts.Worker = w.ID
				c.Tasks[id] = ts
			}
		}
		return nil
	})
	return err
}

// freeName is name, or name 2, 3... if a worker has it.
func freeName(c agentsCfg, name string) string {
	for n := 1; ; n++ {
		try := name
		if n > 1 {
			try = fmt.Sprintf("%s %d", name, n)
		}
		taken := false
		for _, w := range c.Workers {
			taken = taken || strings.EqualFold(w.Name, try)
		}
		if !taken {
			return try
		}
	}
}

func (s *Service) nudge() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// --- The parser-drafting switch, as the AI Parsers card had it ---

// ID is the integration's id.
func (s *Service) ID() string { return "ai" }

// Name is shown on its card.
func (s *Service) Name() string { return "AI Parsers" }

// Description is shown on its card.
func (s *Service) Description() string {
	return "Suggest a parser from sample log lines, with a model on this server or in the cloud."
}

// Info reports parser drafting's state.
func (s *Service) Info(ctx context.Context) (integrations.Info, error) {
	return s.TaskInfo(ctx, TaskParser)
}

// TaskInfo reports a task's state: whether it has a worker that's set up, whether it's on,
// and a summary of its worker.
func (s *Service) TaskInfo(ctx context.Context, task string) (integrations.Info, error) {
	st, err := s.load(ctx)
	if err != nil {
		return integrations.Info{}, err
	}
	c, err := s.agents(ctx)
	if err != nil {
		return integrations.Info{}, err
	}
	w, ok := c.taskWorker(task)
	info := integrations.Info{Configured: ok && workerConfigured(st, w)}
	info.Enabled = info.Configured && (c.Tasks[task].Enabled || task == TaskAlerts)
	if !info.Configured {
		return info, nil
	}
	s.mu.Lock()
	ready, pull := s.readyLocked(st, w), s.pull
	s.mu.Unlock()
	switch svc, cloud := cloudService(w.Provider); {
	case cloud:
		info.Summary = "In the cloud with " + svc.Name + ": " + w.Model + "."
	default:
		info.Summary = "On this server with Ollama: " + w.Model + "."
		if info.Enabled && !ready {
			switch {
			case pull != nil && pull.Model == w.Model && pull.Running && pull.Total > 0:
				info.Summary += fmt.Sprintf(" Downloading, %d%%.", pull.Completed*100/pull.Total)
			case pull != nil && pull.Model == w.Model && pull.Error != "":
				info.Summary += " The download failed: " + pull.Error
			default:
				info.Summary += " Waiting for Ollama."
			}
		}
	}
	return info, nil
}

// SetEnabled turns parser drafting on or off, keeping its worker.
func (s *Service) SetEnabled(ctx context.Context, on bool) error {
	st, err := s.load(ctx)
	if err != nil {
		return err
	}
	c, err := s.agents(ctx)
	if err != nil {
		return err
	}
	w, ok := c.taskWorker(TaskParser)
	if on && (!ok || !workerConfigured(st, w)) {
		return InputError("Set up AI Parsers first.")
	}
	return s.SetTask(ctx, TaskParser, c.Tasks[TaskParser].Worker, on)
}

// Status is what the Parsers page needs: whether to offer suggestions.
type Status struct {
	Enabled  bool   `json:"enabled"`
	Ready    bool   `json:"ready"`
	Model    string `json:"model,omitempty"`
	Provider string `json:"provider,omitempty"`
	// Explain is whether alerts can be explained (the explainer has a worker and is on).
	Explain bool `json:"explain,omitempty"`
}

// Status reports from memory, so it is cheap enough for every page load. A nil Service is off.
func (s *Service) Status() Status {
	if s == nil {
		return Status{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st, c := s.cur, s.ag
	if !s.agentsLoaded {
		c = agentsFrom(st)
	}
	var out Status
	if w, ok := c.taskWorker(TaskExplain); ok && workerConfigured(st, w) && c.Tasks[TaskExplain].Enabled {
		out.Explain = true
	}
	w, ok := c.taskWorker(TaskParser)
	if !ok || !workerConfigured(st, w) || !c.Tasks[TaskParser].Enabled {
		return out
	}
	out.Enabled, out.Ready, out.Model, out.Provider = true, s.readyLocked(st, w), w.Model, w.Provider
	return out
}

// --- Keeping local models ready ---

// Run keeps every local worker's model downloaded, and re-reads the settings now and then
// (a restore or another change).
func (s *Service) Run(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		s.check(ctx)
		select {
		case <-ctx.Done():
			s.mu.Lock()
			if s.pullCancel != nil {
				s.pullCancel()
			}
			s.mu.Unlock()
			return
		case <-t.C:
		case <-s.wake:
		}
	}
}

func (s *Service) check(ctx context.Context) {
	st, err := s.load(ctx)
	if err != nil {
		s.log.Warn("couldn't read the AI settings", "err", err)
		return
	}
	s.reloadAgents()
	c, err := s.agents(ctx)
	if err != nil {
		s.log.Warn("couldn't read the Agents settings", "err", err)
		return
	}
	var models []string
	want := map[string]bool{}
	if CheckOllamaURL(st.OllamaURL) == nil {
		for _, w := range c.Workers {
			k := st.OllamaURL + "|" + w.Model
			if w.Provider == ProviderLocal && w.Model != "" && !want[k] {
				want[k] = true
				models = append(models, w.Model)
			}
		}
	}
	s.mu.Lock()
	if s.pullCancel != nil && !want[s.pullKey] { // no worker needs it now: stop the download
		s.pullCancel()
		s.pullCancel, s.pullKey = nil, ""
	}
	busy := s.pullCancel != nil
	for k := range s.ready {
		if !want[k] {
			delete(s.ready, k)
		}
	}
	s.mu.Unlock()
	if len(models) == 0 {
		return
	}
	o := newOllama(st.OllamaURL, "")
	qctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	installed, err := o.models(qctx)
	if err == nil && o.usingGPU(qctx) {
		s.mu.Lock()
		s.hw.GPU = true
		s.mu.Unlock()
	}
	cancel()
	if err != nil {
		s.mu.Lock()
		wasReady := len(s.ready) > 0
		s.ready = map[string]bool{}
		s.mu.Unlock()
		if wasReady {
			s.log.Warn("Ollama can't be reached; local AI workers are paused", "url", st.OllamaURL, "err", err)
		}
		return
	}
	missing := ""
	for _, m := range models {
		k := st.OllamaURL + "|" + m
		have := hasModel(installed, m)
		s.mu.Lock()
		if have && !s.ready[k] {
			s.log.Info("a local AI model is ready", "model", m, "url", st.OllamaURL)
		}
		s.ready[k] = have
		s.mu.Unlock()
		if !have && missing == "" {
			missing = m
		}
	}
	if busy || missing == "" {
		return
	}
	// Download it, in the background, reporting progress to the page; one at a time.
	key := st.OllamaURL + "|" + missing
	pctx, pcancel := context.WithCancel(ctx)
	s.mu.Lock()
	s.pullKey, s.pullCancel = key, pcancel
	s.pull = &PullStatus{Model: missing, Status: "starting", Running: true}
	s.mu.Unlock()
	s.log.Info("downloading an AI model; this happens once", "model", missing)
	po := newOllama(st.OllamaURL, missing)
	go func() {
		err := po.pull(pctx, func(status string, done, total int64) {
			s.mu.Lock()
			if s.pull != nil && s.pull.Model == missing {
				s.pull.Status = status
				// Ollama reports each file of the model in turn; follow the largest.
				if total > 0 && total >= s.pull.Total {
					s.pull.Completed, s.pull.Total = done, total
				}
			}
			s.mu.Unlock()
		})
		s.mu.Lock()
		if s.pull != nil && s.pull.Model == missing {
			s.pull.Running = false
			if err != nil && pctx.Err() == nil {
				s.pull.Error = err.Error()
			}
		}
		if s.pullKey == key {
			s.pullCancel, s.pullKey = nil, ""
		}
		s.mu.Unlock()
		pcancel()
		if err != nil && pctx.Err() == nil {
			s.log.Warn("AI model download failed; it will be retried", "model", missing, "err", err)
		}
		s.nudge()
	}()
}

// --- Asking ---

// Using describes parser drafting's model for an audit entry, and whether asking it sends data
// off this server.
func (s *Service) Using(ctx context.Context) (name string, cloud bool) {
	return s.TaskUsing(ctx, TaskParser)
}

// TaskUsing describes a task's worker's model, and whether asking it sends data off this server.
func (s *Service) TaskUsing(ctx context.Context, task string) (name string, cloud bool) {
	if s == nil {
		return "", false
	}
	c, err := s.agents(ctx)
	if err != nil {
		return "", false
	}
	st, err := s.current(ctx)
	if err != nil {
		return "", false
	}
	w, ok := c.taskWorker(task)
	if !ok || !workerConfigured(st, w) {
		return "", false
	}
	return describe(w)
}

// Suggest proposes a parser for sample lines with parser drafting's worker.
func (s *Service) Suggest(ctx context.Context, lines []string) (*Suggestion, error) {
	return s.SuggestBy(ctx, "", lines)
}

// SuggestBy is Suggest, recording who asked.
func (s *Service) SuggestBy(ctx context.Context, by string, lines []string) (*Suggestion, error) {
	var out *Suggestion
	err := s.once(ctx, TaskParser, by, false, func(ctx context.Context) (int, string, error) {
		ch, _, err := s.chatterFor(ctx, TaskParser, false)
		if err != nil {
			return len(lines), "", err
		}
		out, err = suggest(ctx, ch, s.log, lines)
		if err != nil {
			return len(lines), "", err
		}
		if out.ModelError != "" {
			// Recorded as a failed run; the caller still gets SIEMLite's own draft.
			return len(lines), "", errModelFell{out.ModelError}
		}
		return len(lines), fmt.Sprintf("Drafted a parser that matches %d of %d lines.", out.Matched, out.Total), nil
	})
	if errors.As(err, new(errModelFell)) {
		err = nil
	}
	return out, err
}

// errModelFell marks a parser suggestion where the model never answered.
type errModelFell struct{ reason string }

func (e errModelFell) Error() string {
	return "the model didn't answer (" + e.reason + "), so SIEMLite's own draft was used"
}

// Ask puts one question to the worker doing alert suggestions and returns its JSON answer, in
// the shape the schema describes. It doesn't need the task switched on, only a worker.
func (s *Service) Ask(ctx context.Context, system, user string, schema any) (string, error) {
	return s.AskTask(ctx, TaskAlerts, "", system, user, schema)
}

// AskTask puts one question to a task's worker. Inside a run (Begin) it counts on that run;
// otherwise it is a run of its own.
func (s *Service) AskTask(ctx context.Context, task, by, system, user string, schema any) (string, error) {
	var out string
	err := s.once(ctx, task, by, true, func(ctx context.Context) (int, string, error) {
		ch, _, err := s.chatterFor(ctx, task, true)
		if err != nil {
			return 0, "", err
		}
		out, err = ch.chat(ctx, []map[string]string{{"role": "system", "content": system}, {"role": "user", "content": user}}, schema)
		return 0, "", err
	})
	return out, err
}

// --- Testing ---

// TestResult is what a connection test found.
type TestResult struct {
	Provider   string       `json:"provider"`
	Installed  []LocalModel `json:"installed,omitempty"`
	HasModel   bool         `json:"has_model"`
	KeyLabel   string       `json:"key_label,omitempty"`
	CreditLeft *float64     `json:"credit_left,omitempty"`
	ModelKnown *bool        `json:"model_known,omitempty"`
}

// Test checks the form's settings (key nil uses the saved key) without saving.
func (s *Service) Test(ctx context.Context, in Settings, key *string) (TestResult, error) {
	switch in.Provider {
	case ProviderLocal:
		if err := CheckOllamaURL(in.OllamaURL); err != nil {
			return TestResult{}, InputError(capitalize(err.Error()) + ".")
		}
		o := newOllama(strings.TrimSpace(in.OllamaURL), in.LocalModel)
		qctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		models, err := o.models(qctx)
		if err != nil {
			return TestResult{}, fmt.Errorf("couldn't reach Ollama at %s: %s", in.OllamaURL, shortErr(err))
		}
		return TestResult{Provider: in.Provider, Installed: models, HasModel: hasModel(models, strings.TrimSpace(in.LocalModel))}, nil
	}
	svc, ok := cloudService(in.Provider)
	if !ok {
		return TestResult{}, InputError("Choose where the model runs: on this server, or with a cloud service.")
	}
	k, err := s.keyFor(ctx, svc, key)
	if err != nil {
		return TestResult{}, err
	}
	r := TestResult{Provider: in.Provider}
	if svc.ID == ProviderCloud {
		o := &openRouter{base: s.baseURL(svc), key: k, http: &http.Client{Timeout: 20 * time.Second}}
		label, left, err := o.keyInfo(ctx)
		if err != nil {
			return TestResult{}, err
		}
		r.KeyLabel, r.CreditLeft = label, left
	}
	// Reading the model list checks the key (OpenRouter's list is public).
	models, _, err := s.CloudModels(ctx, svc.ID, &k)
	if err != nil {
		if svc.ID == ProviderCloud {
			return r, nil
		}
		return TestResult{}, err
	}
	known := false
	for _, m := range models {
		known = known || m.ID == strings.TrimSpace(in.CloudModel)
	}
	r.ModelKnown = &known
	return r, nil
}

// keyFor is the key typed in the form, or else the one saved for the service.
func (s *Service) keyFor(ctx context.Context, svc CloudService, typed *string) (string, error) {
	if typed != nil && strings.TrimSpace(*typed) != "" {
		return strings.TrimSpace(*typed), nil
	}
	st, err := s.load(ctx)
	if err != nil {
		return "", err
	}
	sealed := st.Keys[svc.ID]
	if sealed == "" {
		return "", InputError("Enter your " + svc.Name + " API key (from " + strings.TrimPrefix(svc.KeyURL, "https://") + ").")
	}
	k, err := s.box.Open(sealed)
	if err != nil {
		return "", InputError("The saved " + svc.Name + " key can't be read on this server; enter it again.")
	}
	return k, nil
}

// CloudModels lists a cloud service's models (with the key typed, or the
// saved one; OpenRouter's list needs none and is kept for an hour) and the
// ones recommended from them.
func (s *Service) CloudModels(ctx context.Context, provider string, key *string) ([]CloudModel, []string, error) {
	svc, ok := cloudService(provider)
	if !ok {
		return nil, nil, InputError("There's no cloud service called " + provider + ".")
	}
	if svc.ID == ProviderCloud {
		s.mu.Lock()
		if s.cloud != nil && time.Since(s.cloudAt) < time.Hour {
			c := s.cloud
			s.mu.Unlock()
			return c, recommended(svc, c), nil
		}
		s.mu.Unlock()
	}
	k := ""
	if svc.ID != ProviderCloud {
		var err error
		if k, err = s.keyFor(ctx, svc, key); err != nil {
			return nil, nil, err
		}
	}
	qctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	models, err := listModels(qctx, s.http, svc, s.baseURL(svc), k)
	if err != nil {
		return nil, nil, err
	}
	if svc.ID == ProviderCloud {
		s.mu.Lock()
		s.cloud, s.cloudAt = models, time.Now()
		s.mu.Unlock()
	}
	return models, recommended(svc, models), nil
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
