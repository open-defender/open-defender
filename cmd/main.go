package main

import (
	"fmt"
	"log"
	"open-defender/pkg/app"
	"open-defender/pkg/config"
	lsmactions "open-defender/pkg/lsm-actions"
	"open-defender/pkg/translations"
	"os"
	"strconv"
)

func main() {
	os.Exit(run(os.Args, app.NewWithLanguage, os.Geteuid() == 0))
}

func run(args []string, newApp func(translations.Language) app.App, isRoot bool) int {
	runConfig, err := config.ParseArgs(args)
	lang := runConfig.Language
	if err != nil {
		log.Print(strconv.Quote(lang.ErrorText(err)))
		fmt.Print(lang.Usage())
		return 1
	}

	if runConfig.Help {
		fmt.Print(lang.Usage())
		return 0
	}

	if runConfig.SetLanguage != "" {
		if !isRoot {
			log.Print(strconv.Quote(lang.Text("Run this command as root")))
			return 1
		}
		if err := config.SetLanguage(app.ConfigPath, runConfig.SetLanguage); err != nil {
			log.Print(strconv.Quote(lang.ErrorText(err)))
			return 1
		}
		log.Print(strconv.Quote(fmt.Sprintf(lang.Text("YAML comment language saved: %s"), runConfig.SetLanguage)))
		return 0
	}
	application := newApp(lang)

	if runConfig.Test {
		if err := application.TestConfig(); err != nil {
			log.Print(strconv.Quote(lang.ErrorText(err)))
			return 1
		}
		return 0
	}

	if runConfig.Status {
		if err := application.Status(); err != nil {
			log.Print(strconv.Quote(lang.ErrorText(err)))
			return 1
		}
		return 0
	}

	if !isRoot {
		log.Print(strconv.Quote(lang.Text("Run this command as root")))
		return 1
	}

	lsmActions := lsmactions.NewLSMActions()
	if runConfig.Update {
		if err := application.Update(); err != nil {
			log.Print(strconv.Quote(lang.ErrorText(err)))
			return 1
		}
		isActive, err := lsmActions.CheckIsActive()
		if err != nil || !isActive {
			lsmActions.WriteLSMHelperMessage(lang)
		}
		return 0
	}

	if runConfig.Restart {
		if err := application.Restart(); err != nil {
			log.Print(strconv.Quote(lang.ErrorText(err)))
			return 1
		}
		return 0
	}

	if err := application.Initialize(); err != nil {
		log.Print(strconv.Quote(lang.ErrorText(err)))
		return 1
	}

	if runConfig.Install {
		if err := application.Install(); err != nil {
			log.Print(strconv.Quote(lang.ErrorText(err)))
			return 1
		}
		isActive, err := lsmActions.CheckIsActive()
		if err != nil || !isActive {
			lsmActions.WriteLSMHelperMessage(lang)
		}
		return 0
	}

	application.Run()
	return 0
}
