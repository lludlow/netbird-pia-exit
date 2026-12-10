package provider

import (
	"errors"
	"testing"
)

func TestRetryKeepsMessageAndCause(t *testing.T) {
	cause := errors.New("session expired")
	err := Retry(cause)
	if !errors.Is(err, ErrRetry) || !errors.Is(err, cause) {
		t.Fatalf("errors.Is failed for %v", err)
	}
	if err.Error() != "session expired" {
		t.Errorf("message = %q", err.Error())
	}
}

func TestAuthError(t *testing.T) {
	err := AuthError("bad account number")
	if !errors.Is(err, ErrAuth) || err.Error() != "bad account number" {
		t.Fatalf("err = %v", err)
	}
	if errors.Is(errors.New("other"), ErrAuth) {
		t.Fatal("unrelated error matched ErrAuth")
	}
}

func TestShuffleKeepsEveryServer(t *testing.T) {
	in := []Server{{ID: "a"}, {ID: "b"}, {ID: "c"}}
	out := Shuffle(in)
	if len(out) != 3 || in[0].ID != "a" {
		t.Fatalf("out = %v, in = %v", out, in)
	}
	seen := map[string]bool{}
	for _, s := range out {
		seen[s.ID] = true
	}
	if len(seen) != 3 {
		t.Fatalf("lost servers: %v", out)
	}
}
