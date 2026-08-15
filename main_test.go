package main

import (
	"reflect"
	"testing"
)

func TestTLDFromInput(t *testing.T) {
	tests := map[string]string{
		"example.com":                 "com.",
		"example.com.":                "com.",
		"https://www.example.co.uk/x": "uk.",
		"io":                          "io.",
		"XN--P1AI":                    "xn--p1ai.",
	}

	for input, want := range tests {
		got, err := tldFromInput(input)
		if err != nil {
			t.Fatalf("tldFromInput(%q) returned error: %v", input, err)
		}
		if got != want {
			t.Fatalf("tldFromInput(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestNormalizeFlagArgs(t *testing.T) {
	got := normalizeFlagArgs([]string{"example.com", "--all", "--timeout", "1s", "-ip=6"})
	want := []string{"-all", "-timeout", "1s", "-ip=6", "example.com"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("normalizeFlagArgs() = %#v, want %#v", got, want)
	}
}
