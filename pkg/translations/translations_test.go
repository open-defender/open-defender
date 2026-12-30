package translations

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"
)

func TestCatalog(t *testing.T) {
	spec := regexp.MustCompile("%[a-z%]")
	for _, catalog := range []map[string][2]string{messages, diagnostics} {
		for key, values := range catalog {
			for _, v := range values {
				if v == "" || strings.Join(spec.FindAllString(key, -1), "") != strings.Join(spec.FindAllString(v, -1), "") {
					t.Errorf("bad translation for %q: %q", key, v)
				}
			}
		}
	}
	for key, values := range comments {
		for _, v := range values {
			if v == "" {
				t.Errorf("missing translation for %s", key)
			}
		}
	}
}
func TestMessageLanguage(t *testing.T) {
	cause := errors.New("unexpected value")
	err := fmt.Errorf("validation: %w", Errorf("%s: %w: %q, expected en, ru or zh", "--set-language", cause, "unknown argument"))
	if !errors.Is(err, cause) {
		t.Fatal("lost original cause")
	}
	for lang, marker := range map[Language]string{"": "unexpected value", "en": "unexpected value", "ru": "недопустимое значение", "zh": "无效的值"} {
		text := lang.ErrorText(err)
		if !strings.Contains(text, marker) || !strings.Contains(text, "unknown argument") {
			t.Errorf("%s: %s", lang, text)
		}
		if !strings.Contains(lang.Usage(), "--set-language") || !strings.Contains(lang.Usage(), "-l, --language") {
			t.Fatal(lang)
		}
	}
}
