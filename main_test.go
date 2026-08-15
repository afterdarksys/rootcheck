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

func TestTargetFromInput(t *testing.T) {
	tests := map[string]target{
		"example.com":                 {Name: "example.com.", TLD: "com.", IsTLD: false},
		"example.com.":                {Name: "example.com.", TLD: "com.", IsTLD: false},
		"https://www.example.co.uk/x": {Name: "www.example.co.uk.", TLD: "uk.", IsTLD: false},
		"io":                          {Name: "io.", TLD: "io.", IsTLD: true},
		"XN--P1AI":                    {Name: "xn--p1ai.", TLD: "xn--p1ai.", IsTLD: true},
	}

	for input, want := range tests {
		got, err := targetFromInput(input)
		if err != nil {
			t.Fatalf("targetFromInput(%q) returned error: %v", input, err)
		}
		if got != want {
			t.Fatalf("targetFromInput(%q) = %#v, want %#v", input, got, want)
		}
	}
}

func TestNormalizeFlagArgs(t *testing.T) {
	got := normalizeFlagArgs([]string{"example.com", "-a", "--short", "-t", "1s", "-i=6", "--verbosity=summary"})
	want := []string{"-all", "-short", "-timeout", "1s", "-ip=6", "-verbosity=summary", "example.com"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("normalizeFlagArgs() = %#v, want %#v", got, want)
	}
}

func TestNormalizeFlagArgsHelp(t *testing.T) {
	got := normalizeFlagArgs([]string{"example.com", "--help"})
	want := []string{"-help", "example.com"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("normalizeFlagArgs() = %#v, want %#v", got, want)
	}
}
