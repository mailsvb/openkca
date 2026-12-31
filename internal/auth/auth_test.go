package auth

import (
	"testing"
	"time"
)

func TestPassword(t *testing.T) {
	h := HashPassword([]byte("correct horse"))
	if !ValidHash(h) || ValidHash("garbage") || ValidHash("$argon2id$v=19$m=99999999,t=1,p=1$c2FsdA$a2V5") {
		t.Fatal("ValidHash")
	}
	if !CheckPassword(h, []byte("correct horse")) || CheckPassword(h, []byte("wrong")) || CheckPassword("garbage", nil) {
		t.Fatal("CheckPassword")
	}
	if !CheckPassword(" "+h+"\n", []byte("correct horse")) {
		t.Fatal("CheckPassword with surrounding space")
	}
}

func TestLimiter(t *testing.T) {
	l := NewLimiter(2, time.Minute)
	l.Fail("a")
	if l.Blocked("a") {
		t.Fatal("blocked after one failure")
	}
	l.Fail("a")
	if !l.Blocked("a") || l.Blocked("b") {
		t.Fatal("limiter")
	}
	l.Reset("a")
	if l.Blocked("a") {
		t.Fatal("reset")
	}
}
