package cve

import "regexp"

// Signature is a request or payload that is an attempt on known exploited
// vulnerabilities. Literal is lower-case text the line must contain before the
// regular expression is tried, so most lines cost one substring search.
type Signature struct {
	CVEs    []string
	Name    string
	Literal string
	Re      *regexp.Regexp
}

// Signatures are exploit attempts common enough to show up in web server, proxy and
// firewall logs, each for CVEs in CISA's catalog (checked against the catalog when they were written; TestSignatures has an attack and harmless lines for each).
// They match the request as logged, URL-encoded or not where attackers use both.
var Signatures = []Signature{
	// ${jndi:, or a lookup that starts with another (${${lower:j}ndi:, ${j${::-n}di:), how obfuscated attempts begin.
	{[]string{"CVE-2021-44228"}, "Log4Shell JNDI lookup", "${", regexp.MustCompile(`(?i)\$\{\s*(?:jndi\s*:|[a-z]{0,4}\$\{)`)},
	{[]string{"CVE-2021-44228"}, "Log4Shell JNDI lookup (URL-encoded)", "%24%7b", regexp.MustCompile(`(?i)%24%7b(?:jndi|%24%7b)`)},
	{[]string{"CVE-2021-41773", "CVE-2021-42013"}, "Apache HTTP Server path traversal", "/cgi-bin/", regexp.MustCompile(`(?i)/cgi-bin/(?:[^ "?]*?)(?:\.%2e|%2e%2e|%%32%65|%2e\.)/`)},
	{[]string{"CVE-2021-41773", "CVE-2021-42013"}, "Apache HTTP Server path traversal (icons)", "/icons/", regexp.MustCompile(`(?i)/icons/(?:[^ "?]*?)(?:\.%2e|%2e%2e|%%32%65|%2e\.)/`)},
	{[]string{"CVE-2017-9841"}, "PHPUnit eval-stdin.php", "eval-stdin.php", regexp.MustCompile(`(?i)/phpunit/[^ "?]*eval-stdin\.php`)},
	{[]string{"CVE-2014-6271"}, "Shellshock function definition", "()", regexp.MustCompile(`\(\)\s*\{\s*:\s*;\s*\}\s*;`)},
	{[]string{"CVE-2018-13379"}, "FortiOS SSL VPN path traversal", "fgt_lang", regexp.MustCompile(`(?i)/remote/fgt_lang\?lang=/\.\./`)},
	{[]string{"CVE-2019-19781"}, "Citrix ADC path traversal", "/vpns", regexp.MustCompile(`(?i)/vpns?/\.\.(?:/|%2f)vpns/`)},
	{[]string{"CVE-2023-46805", "CVE-2024-21887"}, "Ivanti Connect Secure authentication bypass", "/api/v1/", regexp.MustCompile(`(?i)/api/v1/(?:totp/user-backup-code|cav/client/status)/\.\./\.\./`)},
	{[]string{"CVE-2018-10561"}, "GPON router authentication bypass", "gponform", regexp.MustCompile(`(?i)/gponform/diag_form\?images/`)},
	{[]string{"CVE-2022-1388", "CVE-2021-22986"}, "F5 BIG-IP iControl REST command", "/mgmt/tm/util/bash", regexp.MustCompile(`(?i)/mgmt/tm/util/bash`)},
	{[]string{"CVE-2020-5902"}, "F5 BIG-IP TMUI path traversal", "/tmui/", regexp.MustCompile(`(?i)/tmui/login\.jsp/\.\.;/`)},
	{[]string{"CVE-2023-1389"}, "TP-Link Archer command injection", "/cgi-bin/luci/", regexp.MustCompile(`(?i)/cgi-bin/luci/;stok=/locale\?form=country`)},
	{[]string{"CVE-2019-11510"}, "Pulse Connect Secure file read", "/dana-na/", regexp.MustCompile(`(?i)/dana-na/\.\./dana/html5acc/guacamole/`)},
	{[]string{"CVE-2021-3129"}, "Laravel Ignition execute-solution", "/_ignition/execute-solution", regexp.MustCompile(`(?i)/_ignition/execute-solution`)},
	{[]string{"CVE-2018-7600"}, "Drupalgeddon2", "element_parents", regexp.MustCompile(`(?i)element_parents=[^ "&]*(?:%23|#)`)},
	{[]string{"CVE-2022-22965"}, "Spring4Shell class loader", "classloader", regexp.MustCompile(`(?i)class\.module\.classloader`)},
	{[]string{"CVE-2017-10271"}, "WebLogic wls-wsat", "/wls-wsat/", regexp.MustCompile(`(?i)/wls-wsat/(?:coordinatorporttype|registrationporttyperpc|participantporttype)`)},
	{[]string{"CVE-2019-2725"}, "WebLogic async response service", "/_async/", regexp.MustCompile(`(?i)/_async/asyncresponseservice`)},
	{[]string{"CVE-2023-22527"}, "Confluence template injection", "text-inline.vm", regexp.MustCompile(`(?i)/template/aui/text-inline\.vm`)},
	{[]string{"CVE-2021-34473"}, "Exchange ProxyShell", "autodiscover", regexp.MustCompile(`(?i)/autodiscover/autodiscover\.json\?@`)},
	{[]string{"CVE-2022-41040"}, "Exchange ProxyNotShell", "autodiscover", regexp.MustCompile(`(?i)/autodiscover/autodiscover\.json\?[^ "]*@[^ "]*/(?:powershell|mapi)`)},
	{[]string{"CVE-2023-34362"}, "MOVEit Transfer moveitisapi", "moveitisapi", regexp.MustCompile(`(?i)/moveitisapi/moveitisapi\.dll\?action=m2`)},
	{[]string{"CVE-2024-4577"}, "PHP-CGI argument injection", "%ad", regexp.MustCompile(`(?i)%ad(?:d|%64)(?:\+|%20)?(?:allow_url_include|auto_prepend_file)`)},
	{[]string{"CVE-2019-9082", "CVE-2018-20062"}, "ThinkPHP invokefunction", "invokefunction", regexp.MustCompile(`(?i)invokefunction&function=call_user_func_array`)},
	{[]string{"CVE-2020-8515"}, "DrayTek Vigor command injection", "mainfunction.cgi", regexp.MustCompile(`(?i)/cgi-bin/mainfunction\.cgi[^ "]*(?:keypath|cvmcmd)=`)},
	{[]string{"CVE-2016-6277"}, "NETGEAR router command injection", "/cgi-bin/;", regexp.MustCompile(`(?i)/cgi-bin/;`)},
	{[]string{"CVE-2022-26134"}, "Confluence OGNL injection", "%7b", regexp.MustCompile(`(?i)/%24%7b[^ "]*(?:runtime|getruntime|exec|@java)[^ "]*%7d/`)},
}
