// Command certping-dns-sync keeps CertPing DNS records in line with a YAML file.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"time"

	"github.com/certping-labs/dns-sync-action/internal/certping"
	"github.com/certping-labs/dns-sync-action/internal/config"
	"github.com/certping-labs/dns-sync-action/internal/gh"
	"github.com/certping-labs/dns-sync-action/internal/plan"
)

var version = "dev"

type options struct {
	file          string
	mode          string
	prune         bool
	maxDeletes    int
	allowDeletes  bool
	overrideLabel string
	commentOnPR   bool
	failOnDrift   bool
	baseURL       string
	pollInterval  time.Duration
	waitTimeout   time.Duration
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr, gh.EnvFromOS(), os.Getenv("CERTPING_API_TOKEN"), nil))
}

func parseFlags(args []string, stderr io.Writer) (options, error) {
	var o options
	fs := flag.NewFlagSet("certping-dns-sync", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&o.file, "file", "certping-dns.yaml", "records file")
	fs.StringVar(&o.mode, "mode", "plan", "plan or apply")
	fs.BoolVar(&o.prune, "prune", false, "also delete live records that are not in the file")
	fs.IntVar(&o.maxDeletes, "max-deletes", 20, "refuse a plan with more deletes than this")
	fs.BoolVar(&o.allowDeletes, "allow-deletes-over-max", false, "let deletes above max-deletes through")
	fs.StringVar(&o.overrideLabel, "override-label", "dns-delete-override", "pull request label that lets deletes above max-deletes through")
	fs.BoolVar(&o.commentOnPR, "comment-on-pr", false, "post or update the plan as a pull request comment")
	fs.BoolVar(&o.failOnDrift, "fail-on-drift", false, "in plan mode, exit 1 when there are changes")
	fs.StringVar(&o.baseURL, "base-url", certping.DefaultBaseURL, "token API base URL")
	fs.DurationVar(&o.pollInterval, "poll-interval", 3*time.Second, "wait between status checks of a PENDING record")
	fs.DurationVar(&o.waitTimeout, "wait-timeout", 5*time.Minute, "longest wait for a PENDING record")
	showVersion := fs.Bool("version", false, "print the version")
	if err := fs.Parse(args); err != nil {
		return o, err
	}
	if *showVersion {
		fmt.Fprintln(stderr, version)
		return o, flag.ErrHelp
	}
	if o.mode != "plan" && o.mode != "apply" {
		return o, fmt.Errorf("mode must be plan or apply, not %q", o.mode)
	}
	if o.maxDeletes < 0 {
		return o, errors.New("max-deletes must not be negative")
	}
	return o, nil
}

// run is the whole command; httpClient is nil outside tests.
func run(ctx context.Context, args []string, stdout, stderr io.Writer, env gh.Env, token string, httpClient *http.Client) int {
	o, err := parseFlags(args, stderr)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	fail := func(err error) int {
		for _, line := range strings.Split(err.Error(), "\n") {
			gh.Annotate(stdout, "error", line)
		}
		return 1
	}
	if token == "" {
		return fail(errors.New("CERTPING_API_TOKEN is not set: pass the api-token input"))
	}
	data, err := os.ReadFile(o.file)
	if err != nil {
		return fail(err)
	}
	file, err := config.Parse(data)
	if err != nil {
		return fail(fmt.Errorf("%s: %w", o.file, err))
	}
	if file.AllZones && o.prune {
		return fail(errors.New(`prune needs an explicit zones list: with zones "*" it would delete every record of every domain the key covers`))
	}

	opts := []certping.Option{certping.WithUserAgent("certping-dns-sync/" + version)}
	if httpClient != nil {
		opts = append(opts, certping.WithHTTPClient(httpClient), certping.WithSleep(func(context.Context, time.Duration) error { return nil }))
	}
	client := certping.New(o.baseURL, token, opts...)

	inputs, err := gather(ctx, client, file)
	if err != nil {
		return fail(err)
	}

	ghClient := env.Client()
	if httpClient != nil {
		ghClient = gh.NewClient(env.APIURL, env.Token, env.Repository, httpClient)
	}
	popts := plan.Options{Prune: o.prune, MaxDeletes: o.maxDeletes, Override: o.allowDeletes}
	p := plan.Build(inputs, popts)
	if p.Blocked != "" && env.Token != "" && env.Repository != "" {
		labelled, err := env.HasOverrideLabel(ctx, ghClient, o.overrideLabel)
		if err != nil {
			gh.Annotate(stdout, "warning", "could not read the pull request labels: "+err.Error())
		}
		if labelled {
			popts.Override = true
			p = plan.Build(inputs, popts)
		}
	}
	p.Text(stdout)
	for _, w := range p.Warnings {
		gh.Annotate(stdout, "warning", w)
	}
	title := fmt.Sprintf("CertPing DNS plan for `%s`", o.file)
	if err := env.AppendSummary(p.Markdown(title)); err != nil {
		gh.Annotate(stdout, "warning", "could not write the job summary: "+err.Error())
	}
	planJSON, _ := json.Marshal(p)
	if err := env.SetOutputs([][2]string{
		{"changes", strconv.Itoa(p.Total())},
		{"creates", strconv.Itoa(p.Creates)},
		{"updates", strconv.Itoa(p.Updates)},
		{"deletes", strconv.Itoa(p.Deletes)},
		{"plan-json", string(planJSON)},
	}); err != nil {
		return fail(fmt.Errorf("write outputs: %w", err))
	}

	if o.mode == "plan" {
		if o.commentOnPR {
			comment(ctx, stdout, env, ghClient, p.Markdown(title))
		}
		switch {
		case p.Blocked != "":
			return fail(errors.New(p.Blocked))
		case o.failOnDrift && p.Total() > 0:
			return fail(fmt.Errorf("drift: %d change(s) needed to match %s", p.Total(), o.file))
		}
		return 0
	}

	writable := map[string]bool{}
	for _, in := range inputs {
		writable[in.Zone.Name] = in.Zone.Status == "" || in.Zone.Writable()
	}
	applier := &plan.Applier{Client: client, PollInterval: o.pollInterval, WaitTimeout: o.waitTimeout, Log: stdout}
	outcomes, err := applier.Apply(ctx, p, writable)
	_ = env.AppendSummary(outcomeMarkdown(outcomes, err))
	if err != nil {
		return fail(err)
	}
	fmt.Fprintf(stdout, "Applied %d change(s).\n", len(outcomes))
	return 0
}

// gather reads the zones the key covers, checks the file names only those, and reads each zone's
// live records.
func gather(ctx context.Context, c *certping.Client, f *config.File) ([]plan.ZoneInput, error) {
	zones, err := c.ListZones(ctx)
	if certping.IsForbidden(err) && !f.AllZones {
		// A key without domains:read cannot list zones, but reading each zone's records answers
		// the same question. The zone's status is then unknown, and the API has the last word.
		return gatherByProbe(ctx, c, f)
	}
	if err != nil {
		return nil, fmt.Errorf("list the key's zones: %w", err)
	}
	covered := map[string]certping.Zone{}
	for _, z := range zones {
		covered[strings.ToLower(strings.TrimSuffix(z.Name, "."))] = z
	}
	var inputs []plan.ZoneInput
	if f.AllZones {
		for _, z := range zones {
			inputs = append(inputs, plan.ZoneInput{Zone: z})
		}
	} else {
		var missing []string
		for _, z := range f.Zones {
			live, ok := covered[z.Name]
			if !ok {
				missing = append(missing, "This API key does not cover "+z.Name)
				continue
			}
			inputs = append(inputs, plan.ZoneInput{Zone: live, Desired: z.Records})
		}
		if len(missing) > 0 {
			return nil, errors.New(strings.Join(missing, "\n"))
		}
	}
	for i := range inputs {
		live, err := c.ListRecords(ctx, inputs[i].Zone.Name, certping.RecordFilter{})
		if err != nil {
			return nil, fmt.Errorf("read the records of %s: %w", inputs[i].Zone.Name, err)
		}
		inputs[i].Live = live
	}
	return inputs, nil
}

func gatherByProbe(ctx context.Context, c *certping.Client, f *config.File) ([]plan.ZoneInput, error) {
	var inputs []plan.ZoneInput
	var missing []string
	for _, z := range f.Zones {
		live, err := c.ListRecords(ctx, z.Name, certping.RecordFilter{})
		switch {
		case certping.IsForbidden(err), certping.IsNotFound(err):
			missing = append(missing, "This API key does not cover "+z.Name)
		case err != nil:
			return nil, fmt.Errorf("read the records of %s: %w", z.Name, err)
		default:
			inputs = append(inputs, plan.ZoneInput{Zone: certping.Zone{Name: z.Name}, Desired: z.Records, Live: live})
		}
	}
	if len(missing) > 0 {
		return nil, errors.New(strings.Join(missing, "\n"))
	}
	return inputs, nil
}

func comment(ctx context.Context, stdout io.Writer, env gh.Env, c *gh.Client, body string) {
	ev, err := env.Event()
	if err != nil || ev.PullRequest == nil {
		return
	}
	if env.Token == "" {
		gh.Annotate(stdout, "warning", "comment-on-pr is on but GITHUB_TOKEN is not set")
		return
	}
	if err := c.UpsertComment(ctx, ev.PullRequest.Number, body); err != nil {
		gh.Annotate(stdout, "warning", "could not comment on the pull request (it needs pull-requests: write): "+err.Error())
	}
}

func outcomeMarkdown(outcomes []plan.Outcome, err error) string {
	var b strings.Builder
	b.WriteString("\n#### Applied\n\n| Action | Zone | Type | Host | Status | Note |\n|---|---|---|---|---|---|\n")
	for _, o := range outcomes {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n", o.Change.Action, o.Change.Zone, o.Change.Record.Type, o.Change.Record.Host, o.Status, o.Note)
	}
	if err != nil {
		fmt.Fprintf(&b, "\n**Stopped:** %s\n", strings.ReplaceAll(err.Error(), "|", `\|`))
	}
	return b.String()
}
