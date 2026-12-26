package codec

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
)

type sampleStruct struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

func TestUnmarshalStrictRejectsAllFourGoJSONPitfalls(t *testing.T) {
	t.Run("valid", func(t *testing.T) {
		var dst sampleStruct
		if err := UnmarshalStrict([]byte(`{"name":"ok","count":3}  `), &dst); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if dst.Name != "ok" || dst.Count != 3 {
			t.Fatalf("got %+v", dst)
		}
	})

	t.Run("invalid_utf8_raw", func(t *testing.T) {
		var dst sampleStruct
		err := UnmarshalStrict([]byte{'{', '"', 'n', 'a', 'm', 'e', '"', ':', '"', 0xff, '"', '}'}, &dst)
		if !errors.Is(err, ErrInvalidUTF8) {
			t.Fatalf("got err=%v, want ErrInvalidUTF8", err)
		}
	})

	t.Run("invalid_utf8_lone_surrogate", func(t *testing.T) {
		var dst sampleStruct
		err := UnmarshalStrict([]byte(`{"name":"\uD800"}`), &dst)
		if !errors.Is(err, ErrInvalidUTF8) {
			t.Fatalf("got err=%v, want ErrInvalidUTF8", err)
		}
	})

	t.Run("unknown_field", func(t *testing.T) {
		var dst sampleStruct
		err := UnmarshalStrict([]byte(`{"name":"ok","extra":1}`), &dst)
		if !errors.Is(err, ErrUnknownField) {
			t.Fatalf("got err=%v, want ErrUnknownField", err)
		}
	})

	t.Run("case_insensitive_field_rejected", func(t *testing.T) {
		var dst sampleStruct
		err := UnmarshalStrict([]byte(`{"Name":"ok","count":1}`), &dst)
		if !errors.Is(err, ErrUnknownField) {
			t.Fatalf("got err=%v, want ErrUnknownField", err)
		}
	})

	t.Run("duplicate_key_top_level", func(t *testing.T) {
		var dst sampleStruct
		err := UnmarshalStrict([]byte(`{"name":"a","name":"b"}`), &dst)
		if !errors.Is(err, ErrDuplicateKey) {
			t.Fatalf("got err=%v, want ErrDuplicateKey", err)
		}
	})

	t.Run("duplicate_key_nested", func(t *testing.T) {
		type outer struct {
			Inner sampleStruct `json:"inner"`
		}
		var dst outer
		err := UnmarshalStrict([]byte(`{"inner":{"count":1,"count":2}}`), &dst)
		if !errors.Is(err, ErrDuplicateKey) {
			t.Fatalf("got err=%v, want ErrDuplicateKey", err)
		}
	})

	t.Run("trailing_json_object", func(t *testing.T) {
		var dst sampleStruct
		err := UnmarshalStrict([]byte(`{"name":"a"}{"name":"b"}`), &dst)
		if !errors.Is(err, ErrTrailingData) {
			t.Fatalf("got err=%v, want ErrTrailingData", err)
		}
	})

	t.Run("trailing_garbage", func(t *testing.T) {
		var dst sampleStruct
		err := UnmarshalStrict([]byte(`{"name":"a"} junk`), &dst)
		if !errors.Is(err, ErrTrailingData) {
			t.Fatalf("got err=%v, want ErrTrailingData", err)
		}
	})

	t.Run("byte_array_exact_length", func(t *testing.T) {
		type holder struct {
			Digest [4]byte `json:"digest"`
		}
		var ok holder
		if err := UnmarshalStrict([]byte(`{"digest":[1,2,3,4]}`), &ok); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if ok.Digest != [4]byte{1, 2, 3, 4} {
			t.Fatalf("got %v", ok.Digest)
		}
		var short holder
		if err := UnmarshalStrict([]byte(`{"digest":[1,2]}`), &short); err == nil {
			t.Fatal("expected short array decode to fail")
		}
		var long holder
		if err := UnmarshalStrict([]byte(`{"digest":[1,2,3,4,5]}`), &long); err == nil {
			t.Fatal("expected long array decode to fail")
		}
	})
}

func TestMarshalCanonicalNoHTMLEscapeNoTrailingNewline(t *testing.T) {
	v := struct {
		Text   string  `json:"text"`
		Digest [3]byte `json:"digest"`
	}{
		Text:   "a < b && c > d 中文",
		Digest: [3]byte{1, 2, 255},
	}
	got, err := MarshalCanonical(v)
	if err != nil {
		t.Fatalf("MarshalCanonical failed: %v", err)
	}
	want := `{"text":"a < b && c > d 中文","digest":[1,2,255]}`
	if string(got) != want {
		t.Fatalf("got %s, want %s", got, want)
	}
	if bytes.HasSuffix(got, []byte{'\n'}) {
		t.Fatal("MarshalCanonical must not append trailing newline")
	}
}

func TestOptThreeStates(t *testing.T) {
	type patch struct {
		Title Opt[string] `json:"title,omitzero"`
	}

	var omitted patch
	if err := UnmarshalStrict([]byte(`{}`), &omitted); err != nil {
		t.Fatalf("omitted: %v", err)
	}
	if omitted.Title.Set || omitted.Title.Valid {
		t.Fatalf("omitted got %+v", omitted.Title)
	}
	b, err := MarshalCanonical(omitted)
	if err != nil || string(b) != `{}` {
		t.Fatalf("marshal omitted = %q, err=%v", b, err)
	}

	var explicitNull patch
	if err := UnmarshalStrict([]byte(`{"title":null}`), &explicitNull); err != nil {
		t.Fatalf("null: %v", err)
	}
	if !explicitNull.Title.Set || explicitNull.Title.Valid {
		t.Fatalf("null got %+v", explicitNull.Title)
	}
	b, err = MarshalCanonical(explicitNull)
	if err != nil || string(b) != `{"title":null}` {
		t.Fatalf("marshal null = %q, err=%v", b, err)
	}

	var present patch
	if err := UnmarshalStrict([]byte(`{"title":"hi <x>"}`), &present); err != nil {
		t.Fatalf("present: %v", err)
	}
	if !present.Title.Set || !present.Title.Valid || present.Title.Value != "hi <x>" {
		t.Fatalf("present got %+v", present.Title)
	}
	b, err = MarshalCanonical(present)
	if err != nil || string(b) != `{"title":"hi <x>"}` {
		t.Fatalf("marshal present = %q, err=%v", b, err)
	}
}

func TestNonNilSlice(t *testing.T) {
	type box struct {
		Items NonNilSlice[string] `json:"items"`
	}
	var zero box
	b, err := MarshalCanonical(zero)
	if err != nil {
		t.Fatalf("marshal zero: %v", err)
	}
	if string(b) != `{"items":[]}` {
		t.Fatalf("got %s, want {\"items\":[]}", b)
	}

	var decoded box
	if err := UnmarshalStrict([]byte(`{"items":[]}`), &decoded); err != nil {
		t.Fatalf("unmarshal empty: %v", err)
	}
	if decoded.Items == nil || len(decoded.Items) != 0 {
		t.Fatalf("expected non-nil empty slice, got %#v", decoded.Items)
	}
}

func TestTaggedAdjacentAndExternalHelpers(t *testing.T) {
	tag, err := PeekTag([]byte(`{"kind":"alpha","a":7}`), "kind")
	if err != nil || tag != "alpha" {
		t.Fatalf("PeekTag = (%q, %v)", tag, err)
	}
	if _, err := PeekTag([]byte(`{"a":7}`), "kind"); !errors.Is(err, ErrMissingDiscriminator) {
		t.Fatalf("want ErrMissingDiscriminator, got %v", err)
	}
	if _, err := PeekTag([]byte(`{"kind":"a","kind":"b"}`), "kind"); !errors.Is(err, ErrDuplicateKey) {
		t.Fatalf("want ErrDuplicateKey, got %v", err)
	}

	tag, raw, hasContent, err := UnmarshalAdjacent([]byte(`{"kind":"text","value":"hi"}`), "kind", "value")
	if err != nil || tag != "text" || !hasContent || string(raw) != `"hi"` {
		t.Fatalf("UnmarshalAdjacent = (%q, %s, %v, %v)", tag, raw, hasContent, err)
	}
	if _, _, _, err := UnmarshalAdjacent([]byte(`{"kind":"text","value":"hi","extra":1}`), "kind", "value"); !errors.Is(err, ErrUnknownField) {
		t.Fatalf("want ErrUnknownField, got %v", err)
	}
	if _, _, _, err := UnmarshalAdjacent([]byte(`{"kind":"text","kind":"text"}`), "kind", "value"); !errors.Is(err, ErrDuplicateKey) {
		t.Fatalf("want ErrDuplicateKey, got %v", err)
	}

	adjBytes, err := MarshalAdjacent("kind", "text", "value", "a<&>b", true)
	if err != nil || string(adjBytes) != `{"kind":"text","value":"a<&>b"}` {
		t.Fatalf("MarshalAdjacent = (%s, %v)", adjBytes, err)
	}
	unitBytes, err := MarshalAdjacent("kind", "always", "expr", nil, false)
	if err != nil || string(unitBytes) != `{"kind":"always"}` {
		t.Fatalf("MarshalAdjacent unit = (%s, %v)", unitBytes, err)
	}
	var check json.RawMessage
	if err := UnmarshalStrict(adjBytes, &check); err != nil {
		t.Fatalf("strict re-parse failed: %v", err)
	}

	// External enum marshal/unmarshal parity with ipc/protocol.go.
	extBytes, err := MarshalExternalVariant("ping", struct {
		Text string `json:"text"`
	}{Text: "a<&>b"})
	if err != nil || string(extBytes) != `{"ping":{"text":"a<&>b"}}` {
		t.Fatalf("MarshalExternalVariant = (%s, %v)", extBytes, err)
	}
	variant, body, isUnit, err := UnmarshalExternalEnum(extBytes)
	if err != nil || variant != "ping" || isUnit || string(body) != `{"text":"a<&>b"}` {
		t.Fatalf("UnmarshalExternalEnum object = (%q, %s, %v, %v)", variant, body, isUnit, err)
	}
	variant, body, isUnit, err = UnmarshalExternalEnum([]byte(`"health"`))
	if err != nil || variant != "health" || !isUnit || body != nil {
		t.Fatalf("UnmarshalExternalEnum unit = (%q, %s, %v, %v)", variant, body, isUnit, err)
	}
	if _, _, _, err := UnmarshalExternalEnum([]byte(`{}`)); !errors.Is(err, ErrMissingDiscriminator) {
		t.Fatalf("empty object got %v, want ErrMissingDiscriminator", err)
	}
	if _, _, _, err := UnmarshalExternalEnum([]byte(`{"a":1,"b":2}`)); !errors.Is(err, ErrUnknownField) {
		t.Fatalf("multi-key got %v, want ErrUnknownField", err)
	}
	if _, _, _, err := UnmarshalExternalEnum([]byte(`"health" trailing`)); !errors.Is(err, ErrTrailingData) {
		t.Fatalf("trailing unit got %v, want ErrTrailingData", err)
	}
	if _, _, _, err := UnmarshalExternalEnum([]byte(`123`)); !errors.Is(err, ErrMissingDiscriminator) {
		t.Fatalf("non-string/object got %v, want ErrMissingDiscriminator", err)
	}
}
