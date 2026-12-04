package entra

import (
	"testing"

	"siemlite/pkg/storage"
)

func TestShowableName(t *testing.T) {
	all := []storage.User{
		{ID: 1, Username: "admin"},
		{ID: 2, Username: "root"},
		{ID: 3, Username: "jane.doe@example.com", DisplayName: "Jane Doe"},
		{ID: 4, Username: "john.doe@example.com"},
		{ID: 5, Username: "poe"},
		{ID: 6, Username: "dam"},
	}
	me := all[3]
	for raw, want := range map[string]string{
		// Real names are shown, tidied.
		"John Doe":             "John Doe",
		"  Jöhn   Döe-O'Doe ":  "Jöhn Döe-O'Doe",
		"Джон Доу":             "Джон Доу", // all Cyrillic is a name
		"Doe, John Jr.":        "Doe, John Jr.",
		"Ｊｏｈｎ　Ｄｏｅ":             "John Doe", // fullwidth becomes ordinary
		"John\u200b Doe\u00ad": "John Doe", // invisible characters go
		// Anything that could pass for another account is not.
		"ADMIN":                       "",
		"ＡＤＭＩＮ":                       "", // fullwidth
		"ad\u200bmin":                 "", // zero-width space
		"аdmin":                       "", // Cyrillic а: mixed alphabets
		"аԁміп":                       "", // all Cyrillic, looks like admin (п isn't in Unicode's list)
		"\u0440\u043e\u0435":          "", // all Cyrillic р о е, looks like the user poe
		"Admİn":                       "", // dotted capital I
		"r00t":                        "", // digits for letters
		"Jane  Doe":                   "", // another person's display name
		"jane doe":                    "",
		"Jаne Doe":                    "", // with a Cyrillic а
		"jane.doe@example.com":        "", // an @ in any form
		"jane.doe＠example.com":        "",
		"John (john.doe@example.com)": "",
		"John （john）":                 "",        // fullwidth brackets
		"John ❨john❩":                 "",        // ornamental brackets
		"john.doe@example.com":        "",        // its own username
		"John\u202eDoe":               "JohnDoe", // a direction override goes
		"<script>":                    "",
		"":                            "",
		"   ":                         "",
		"123":                         "", // no letters
	} {
		if got := ShowableName(raw, me, all); got != want {
			t.Errorf("ShowableName(%q) = %q, want %q", raw, got, want)
		}
	}
	// Scripts: one alphabet, or Latin with the usual Chinese, Japanese and
	// Korean combinations; nothing else mixed.
	for raw, want := range map[string]string{
		"Doe 日本語":            "Doe 日本語",
		"日本語 にほんご ニホンゴ":      "日本語 にほんご ニホンゴ",
		"한국어 Doe":            "한국어 Doe",
		"Doe Αλφα":           "",
		"\u0531rmen":         "", // Armenian Ա with Latin
		"\u13a0\u13aa\u13b7": "", // all Cherokee, looks like the user dam
	} {
		if got := ShowableName(raw, me, all); got != want {
			t.Errorf("ShowableName(%q) = %q, want %q", raw, got, want)
		}
	}
	// Someone keeps their own display name.
	if got := ShowableName("Jane Doe", all[2], all); got != "Jane Doe" {
		t.Errorf("own name = %q", got)
	}
}
