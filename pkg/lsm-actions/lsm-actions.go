package lsmactions

import (
	"fmt"
	"open-defender/pkg/translations"
	"os"
	"strings"
)

type LSMActions interface {
	CheckIsActive() (bool, error)
	WriteLSMHelperMessage(lang translations.Language)
}

type lsmActions struct {
}

func NewLSMActions() LSMActions {
	return &lsmActions{}
}

func (la *lsmActions) CheckIsActive() (bool, error) {
	data, err := os.ReadFile("/sys/kernel/security/lsm")
	if err != nil {
		return false, err
	}
	return strings.Contains(string(data), "bpf"), nil
}

func (la *lsmActions) WriteLSMHelperMessage(lang translations.Language) {
	fmt.Println(lang.LSMHelp())
}
