package codec

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"testing"
)

type sampleStruct struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

func TestUnmarshalStrictRejectsAllFourGoJSONPitfalls(t *testing.T) {
	var valid sampleStruct
	if err := UnmarshalStrict([]byte(`{"name":"ok","count":3}  `), &valid); err != nil || valid.Name != "ok" || valid.Count != 3 {
		t.Fatalf("valid unmarshal = (%+v, %v)", valid, err)
	}

	for _, tc := range []struct {
		name string
		raw  []byte
		want error
	}{
		{"invalid_utf8_raw", []byte{'{', '"', 'n', 'a', 'm', 'e', '"', ':', '"', 0xff, '"', '}'}, ErrInvalidUTF8},
		{"invalid_utf8_lone_surrogate", []byte(`{"name":"\uD800"}`), ErrInvalidUTF8},
		{"unknown_field", []byte(`{"name":"ok","extra":1}`), ErrUnknownField},
		{"case_insensitive_field", []byte(`{"Name":"ok","count":1}`), ErrUnknownField},
		{"duplicate_key_top_level", []byte(`{"name":"a","name":"b"}`), ErrDuplicateKey},
		{"trailing_json_object", []byte(`{"name":"a"}{"name":"b"}`), ErrTrailingData},
		{"trailing_garbage", []byte(`{"name":"a"} junk`), ErrTrailingData},
	} {
		var dst sampleStruct
		if err := UnmarshalStrict(tc.raw, &dst); !errors.Is(err, tc.want) {
			t.Fatalf("%s: got err=%v, want %v", tc.name, err, tc.want)
		}
	}

	var nested struct {
		Inner sampleStruct `json:"inner"`
	}
	if err := UnmarshalStrict([]byte(`{"inner":{"count":1,"count":2}}`), &nested); !errors.Is(err, ErrDuplicateKey) {
		t.Fatalf("duplicate_key_nested: got %v, want ErrDuplicateKey", err)
	}

	type holder struct {
		Digest [4]byte `json:"digest"`
	}
	var ok holder
	if err := UnmarshalStrict([]byte(`{"digest":[1,2,3,4]}`), &ok); err != nil || ok.Digest != [4]byte{1, 2, 3, 4} {
		t.Fatalf("exact byte array = (%v, %v)", ok.Digest, err)
	}
	for _, bad := range []string{`{"digest":[1,2]}`, `{"digest":[1,2,3,4,5]}`} {
		var h holder
		if err := UnmarshalStrict([]byte(bad), &h); err == nil {
			t.Fatalf("expected failure for %s", bad)
		}
	}
}

func TestMarshalCanonicalNoHTMLEscapeNoTrailingNewline(t *testing.T) {
	v := struct {
		Text   string  `json:"text"`
		Digest [3]byte `json:"digest"`
	}{Text: "a < b && c > d 中文", Digest: [3]byte{1, 2, 255}}
	got, err := MarshalCanonical(v)
	want := `{"text":"a < b && c > d 中文","digest":[1,2,255]}`
	if err != nil || string(got) != want || bytes.HasSuffix(got, []byte{'\n'}) {
		t.Fatalf("MarshalCanonical = (%q, %v), want %q", got, err, want)
	}
}

func TestOptThreeStates(t *testing.T) {
	type patch struct {
		Title Opt[string] `json:"title,omitzero"`
	}
	for _, tc := range []struct {
		raw      string
		set, val bool
		wantVal  string
	}{
		{`{}`, false, false, ""},
		{`{"title":null}`, true, false, ""},
		{`{"title":"hi <x>"}`, true, true, "hi <x>"},
	} {
		var p patch
		if err := UnmarshalStrict([]byte(tc.raw), &p); err != nil {
			t.Fatalf("%s unmarshal: %v", tc.raw, err)
		}
		if p.Title.Set != tc.set || p.Title.Valid != tc.val || p.Title.Value != tc.wantVal {
			t.Fatalf("%s got %+v", tc.raw, p.Title)
		}
		if b, err := MarshalCanonical(p); err != nil || string(b) != tc.raw {
			t.Fatalf("%s marshal = (%q, %v)", tc.raw, b, err)
		}
	}
}

func TestNonNilSlice(t *testing.T) {
	type box struct {
		Items NonNilSlice[string] `json:"items"`
	}
	var zero box
	if b, err := MarshalCanonical(zero); err != nil || string(b) != `{"items":[]}` {
		t.Fatalf("marshal zero = (%q, %v)", b, err)
	}
	var decoded box
	if err := UnmarshalStrict([]byte(`{"items":[]}`), &decoded); err != nil || decoded.Items == nil || len(decoded.Items) != 0 {
		t.Fatalf("unmarshal empty = (%#v, %v)", decoded.Items, err)
	}
}

func TestCanonicalHashing(t *testing.T) {
	if _, err := SHA256Canonical("", 1, "x"); err == nil {
		t.Fatal("empty schemaTag must fail")
	}

	obj := map[string]any{"b": 2, "a": 1}
	env, err := MarshalCanonicalEnvelope("test.hash", 2, obj)
	wantEnv := `{"schema_tag":"test.hash","schema_version":2,"value":{"a":1,"b":2}}`
	if err != nil || string(env) != wantEnv {
		t.Fatalf("env = (%s, %v), want %s", env, err, wantEnv)
	}
	if sum, err := SHA256Canonical("test.hash", 2, obj); err != nil || sum != sha256.Sum256(env) {
		t.Fatalf("SHA256Canonical mismatch: err=%v", err)
	}
	mac, err := HMACCanonical([]byte("k"), "test.hash", 2, obj)
	if err != nil {
		t.Fatalf("HMACCanonical: %v", err)
	}
	hm := hmac.New(sha256.New, []byte("k"))
	hm.Write(env)
	var wantMac [32]byte
	hm.Sum(wantMac[:0])
	if mac != wantMac {
		t.Fatalf("HMACCanonical mismatch: got %x want %x", mac, wantMac)
	}
}
