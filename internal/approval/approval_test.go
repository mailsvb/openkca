package approval

import (
	"testing"
	"time"
)

func TestSet(t *testing.T) {
	var s Set
	tok := s.Approve("a")
	if s.TakeApproval("", "a") || s.TakeApproval("x", "a") {
		t.Error("an unknown token was taken")
	}
	if !s.TakeApproval(tok, "a") || s.TakeApproval(tok, "a") {
		t.Error("an approval must count once")
	}
	tok = s.Approve("a")
	if s.TakeApproval(tok, "b") || s.TakeApproval(tok, "a") {
		t.Error("used for another action, a token must be refused and gone")
	}
	old := For
	defer func() { For = old }()
	For = -time.Second
	if tok = s.Approve("a"); s.TakeApproval(tok, "a") {
		t.Error("an expired approval was taken")
	}
}
