package instance

import "testing"

func envContains(env []string, pair string) bool {
	for _, item := range env {
		if item == pair {
			return true
		}
	}
	return false
}

func TestMergeEnvDisablesTUIWhenRequested(t *testing.T) {
	env := mergeEnv(map[string]string{}, true)
	if !envContains(env, "PPP_NO_TUI=true") {
		t.Fatal("expected PPP_NO_TUI=true when TUIEnabled=false and env has no override")
	}
}

func TestMergeEnvHonorsExplicitNoTUIOverride(t *testing.T) {
	env := mergeEnv(map[string]string{"PPP_NO_TUI": "false"}, true)
	if envContains(env, "PPP_NO_TUI=true") {
		t.Fatal("explicit PPP_NO_TUI=false must not be overridden by default")
	}
	if !envContains(env, "PPP_NO_TUI=false") {
		t.Fatal("expected explicit PPP_NO_TUI=false to be passed through")
	}
}

func TestMergeEnvKeepsTUIWhenEnabled(t *testing.T) {
	env := mergeEnv(map[string]string{}, false)
	if envContains(env, "PPP_NO_TUI=true") {
		t.Fatal("PPP_NO_TUI=true must not be injected when TUIEnabled=true")
	}
}
