// Package gh is the GitHub side: Actions files and environment, and the REST calls for the pull
// request comment and labels.
package gh

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
)

// Env is what a run reads from the Actions environment.
type Env struct {
	OutputPath  string
	SummaryPath string
	EventName   string
	EventPath   string
	Repository  string
	SHA         string
	APIURL      string
	Token       string
}

func EnvFromOS() Env {
	api := os.Getenv("GITHUB_API_URL")
	if api == "" {
		api = "https://api.github.com"
	}
	return Env{
		OutputPath:  os.Getenv("GITHUB_OUTPUT"),
		SummaryPath: os.Getenv("GITHUB_STEP_SUMMARY"),
		EventName:   os.Getenv("GITHUB_EVENT_NAME"),
		EventPath:   os.Getenv("GITHUB_EVENT_PATH"),
		Repository:  os.Getenv("GITHUB_REPOSITORY"),
		SHA:         os.Getenv("GITHUB_SHA"),
		APIURL:      strings.TrimSuffix(api, "/"),
		Token:       os.Getenv("GITHUB_TOKEN"),
	}
}

// SetOutputs appends outputs to GITHUB_OUTPUT, each in the delimited form so a value may hold any
// text. It does nothing outside Actions.
func (e Env) SetOutputs(outputs [][2]string) error {
	if e.OutputPath == "" {
		return nil
	}
	f, err := os.OpenFile(e.OutputPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	for _, kv := range outputs {
		delim := "EOF_" + randomHex()
		if _, err := fmt.Fprintf(f, "%s<<%s\n%s\n%s\n", kv[0], delim, kv[1], delim); err != nil {
			return err
		}
	}
	return nil
}

// AppendSummary adds markdown to the job summary. It does nothing outside Actions.
func (e Env) AppendSummary(markdown string) error {
	if e.SummaryPath == "" {
		return nil
	}
	f, err := os.OpenFile(e.SummaryPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(markdown + "\n")
	return err
}

func randomHex() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Event is the part of the triggering event's payload the action reads.
type Event struct {
	PullRequest *struct {
		Number int     `json:"number"`
		Labels []Label `json:"labels"`
	} `json:"pull_request"`
}

type Label struct {
	Name string `json:"name"`
}

func (e Env) Event() (Event, error) {
	var ev Event
	if e.EventPath == "" {
		return ev, nil
	}
	data, err := os.ReadFile(e.EventPath)
	if err != nil {
		return ev, err
	}
	err = json.Unmarshal(data, &ev)
	return ev, err
}

// Annotate writes a workflow command so the message shows on the run page; outside Actions it is a
// plain line.
func Annotate(w io.Writer, level, msg string) {
	if os.Getenv("GITHUB_ACTIONS") != "true" {
		fmt.Fprintf(w, "%s: %s\n", level, msg)
		return
	}
	msg = strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A").Replace(msg)
	fmt.Fprintf(w, "::%s::%s\n", level, msg)
}
