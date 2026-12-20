// Package locale is the one list of languages RD Panel speaks and the
// server-side texts in each of them: e-mails and the OIDC result and
// confirmation pages.
//
// Adding a language takes its code here, messages/<code>.json next to this
// file, web/src/i18n/locales/<code>.json and the Locale enum in
// api/openapi.yaml. The tests of this package fail until all four agree, so
// nothing is half added.
package locale

import (
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Default is the language used when nothing else is known or supported.
const Default = "en"

// supported lists the ISO 639-1 codes, Default first. A code is what the API
// sends and what users.locale and mail.default_locale store.
var supported = []string{"en", "ru", "de", "zh", "ar", "es", "hu"}

// Supported returns every language code, Default first.
func Supported() []string { return slices.Clone(supported) }

// Valid reports whether code is a supported language code, exactly as the
// API sends it ("ru", not "ru-RU" or "RU").
func Valid(code string) bool { return slices.Contains(supported, code) }

// Normalize maps a language tag ("ru-RU", "DE", "de_AT") to its supported
// code, or "" when the language is not supported.
func Normalize(tag string) string {
	tag = strings.ToLower(strings.TrimSpace(tag))
	if i := strings.IndexAny(tag, "-_"); i > 0 {
		tag = tag[:i]
	}
	if Valid(tag) {
		return tag
	}
	return ""
}

// Match picks the supported language a browser prefers from an
// Accept-Language header ("de-AT,de;q=0.9,en;q=0.8"), honouring the q values,
// and returns Default when it lists none of them.
func Match(acceptLanguage string) string {
	type pref struct {
		code string
		q    float64
	}
	var prefs []pref
	for _, part := range strings.Split(acceptLanguage, ",") {
		tag, params, _ := strings.Cut(part, ";")
		q := 1.0
		if v, ok := strings.CutPrefix(strings.TrimSpace(params), "q="); ok {
			f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
			if err != nil {
				continue
			}
			q = f
		}
		if code := Normalize(tag); code != "" && q > 0 {
			prefs = append(prefs, pref{code, q})
		}
	}
	// Stable: of equal weight the one listed first wins, as browsers intend.
	sort.SliceStable(prefs, func(i, j int) bool { return prefs[i].q > prefs[j].q })
	if len(prefs) == 0 {
		return Default
	}
	return prefs[0].code
}
