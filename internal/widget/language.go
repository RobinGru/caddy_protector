package widget

import "golang.org/x/text/language"

// PageCopy contains presentation text for the built-in verification page.
type PageCopy struct {
	Language, Title, Description, Initial, ProgressLabel, Retry, NoScript string
}

var germanPage = PageCopy{
	Language:      "de",
	Title:         "Sicherheitsprüfung",
	Description:   "Diese Website schützt sich vor automatisierten Anfragen.",
	Initial:       "Prüfung läuft …",
	ProgressLabel: "Fortschritt der Prüfung",
	Retry:         "Erneut versuchen",
	NoScript:      "Aktiviere JavaScript, um fortzufahren.",
}

var englishPage = PageCopy{
	Language:      "en",
	Title:         "Security check",
	Description:   "This website protects itself from automated requests.",
	Initial:       "Checking …",
	ProgressLabel: "Verification progress",
	Retry:         "Try again",
	NoScript:      "Enable JavaScript to continue.",
}

// LocalizePage uses the first supported language in preference order.
// Keep German for missing or invalid headers and use English for other locales.
func LocalizePage(acceptLanguage string) PageCopy {
	tags, _, err := language.ParseAcceptLanguage(acceptLanguage)
	if err != nil || len(tags) == 0 {
		return germanPage
	}
	for _, tag := range tags {
		base, _ := tag.Base()
		switch base.String() {
		case "de":
			return germanPage
		case "en":
			return englishPage
		}
	}
	return englishPage
}
