package config

import (
	"fmt"
	"open-defender/pkg/translations"
	"strings"
)

type RunConfig struct {
	Language    translations.Language
	SetLanguage string
	Install     bool
	Update      bool
	Test        bool
	Status      bool
	Restart     bool
	Help        bool
}

func ParseArgs(argv []string) (*RunConfig, error) {
	runConfig := &RunConfig{}

	var argErr error
	for i := 1; i < len(argv); i++ {
		arg := argv[i]
		flag, value, inline := strings.Cut(arg, "=")
		if flag == "-l" || flag == "--language" || flag == "--set-language" {
			if !inline && i+1 < len(argv) && !strings.HasPrefix(argv[i+1], "-") {
				i++
				value = argv[i]
			}
			if !translations.Language(value).Valid() {
				argErr = translations.Errorf("%s: %w: %q, expected en, ru or zh", flag, ErrInvalidValue, value)
				continue
			}
			if flag == "--set-language" {
				runConfig.SetLanguage = value
			} else {
				runConfig.Language = translations.Language(value)
			}
			continue
		}
		switch arg {
		case "-i", "--install":
			runConfig.Install = true
		case "-u", "--update":
			runConfig.Update = true
		case "-t", "--test":
			runConfig.Test = true
		case "-s", "--status":
			runConfig.Status = true
		case "-r", "--restart":
			runConfig.Restart = true
		case "-h", "--help":
			runConfig.Help = true
		default:
			argErr = fmt.Errorf("%w: %q", ErrUnknownArgument, arg)
		}
	}

	hasCommand := runConfig.Install || runConfig.Update || runConfig.Restart || runConfig.Test || runConfig.Status
	if runConfig.SetLanguage != "" && hasCommand {
		argErr = fmt.Errorf("--set-language must be run separately")
	}
	if runConfig.Language != "" && runConfig.SetLanguage == "" && !hasCommand {
		runConfig.Help = true
	}
	return runConfig, argErr
}
