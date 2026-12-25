package codex

import (
	"testing"

	"evertrace/internal/adapter"
	"evertrace/internal/model"
)

func TestClassifyRecordClosedMatrix(t *testing.T) {
	t.Parallel()

	a := New()
	defer a.Close()
	if a.AllowCorruptLineGaps() {
		t.Fatal("Codex must have AllowCorruptLineGaps() == false")
	}

	cases := []struct {
		name        string
		line        string
		wantErr     bool
		wantRole    model.ObservationRole
		wantSurface bool
		wantUnsup   adapter.UnsupportedRecordReason
		wantTime    bool
	}{
		{
			name:        "session_meta state probe",
			line:        `{"timestamp":"2026-10-18T12:00:00.123Z","type":"session_meta","payload":{"id":"019d0000-0000-7000-8000-000000000001"}}`,
			wantRole:    model.ObservationRoleStateProbe,
			wantSurface: false,
			wantTime:    true,
		},
		{
			name:        "turn_context state probe",
			line:        `{"type":"turn_context","payload":{"cwd":"/repo"}}`,
			wantRole:    model.ObservationRoleStateProbe,
			wantSurface: false,
		},
		{
			name:        "event_msg user_message",
			line:        `{"timestamp":"2026-10-18T12:00:00Z","type":"event_msg","payload":{"type":"user_message","message":"hello"}}`,
			wantRole:    model.ObservationRoleMessage,
			wantSurface: true,
			wantTime:    true,
		},
		{
			name:        "event_msg agent_message",
			line:        `{"type":"event_msg","payload":{"type":"agent_message","message":"hi"}}`,
			wantRole:    model.ObservationRoleMessage,
			wantSurface: true,
		},
		{
			name:        "item_completed UserMessage lowercase text valid",
			line:        `{"type":"event_msg","payload":{"type":"item_completed","thread_id":"t1","turn_id":"u1","item":{"type":"UserMessage","id":"m1","content":[{"type":"text","text":"hello","text_elements":[{"byte_range":{"start":0,"end":5},"placeholder":null}]}]}}}`,
			wantRole:    model.ObservationRoleMessage,
			wantSurface: true,
		},
		{
			name:        "item_completed UserMessage rejects capital Text",
			line:        `{"type":"event_msg","payload":{"type":"item_completed","thread_id":"t1","turn_id":"u1","item":{"type":"UserMessage","id":"m1","content":[{"type":"Text","text":"hello"}]}}}`,
			wantRole:    model.ObservationRoleOther,
			wantSurface: false,
			wantUnsup:   adapter.UnsupportedUnknownRecordType,
		},
		{
			name:        "item_completed AgentMessage capital Text valid with optional fields",
			line:        `{"type":"event_msg","payload":{"type":"item_completed","thread_id":"t1","turn_id":"u1","completed_at_ms":1000,"item":{"type":"AgentMessage","id":"a1","content":[{"type":"Text","text":"done"}],"phase":"final_answer","delivery":"async","memory_citation":{"entries":[{"path":"a.go","lineStart":1,"lineEnd":5,"note":"ok"}],"rolloutIds":["r1"]},"questions":[{"title":"Next?","options":["a","b"]}]}}}`,
			wantRole:    model.ObservationRoleMessage,
			wantSurface: true,
		},
		{
			name:        "item_completed AgentMessage rejects lowercase text",
			line:        `{"type":"event_msg","payload":{"type":"item_completed","thread_id":"t1","turn_id":"u1","item":{"type":"AgentMessage","id":"a1","content":[{"type":"text","text":"done"}]}}}`,
			wantRole:    model.ObservationRoleOther,
			wantSurface: false,
			wantUnsup:   adapter.UnsupportedUnknownRecordType,
		},
		{
			name:        "item_completed AgentMessage rejects text_elements",
			line:        `{"type":"event_msg","payload":{"type":"item_completed","thread_id":"t1","turn_id":"u1","item":{"type":"AgentMessage","id":"a1","content":[{"type":"Text","text":"done","text_elements":[]}]}}}`,
			wantRole:    model.ObservationRoleOther,
			wantSurface: false,
			wantUnsup:   adapter.UnsupportedUnknownRecordType,
		},
		{
			name:        "item_completed CommandExecution valid",
			line:        `{"type":"event_msg","payload":{"type":"item_completed","thread_id":"t1","turn_id":"u1","item":{"type":"CommandExecution","id":"c1","command":["go","test"],"cwd":"/repo","parsed_cmd":[],"source":"agent","status":"completed","exit_code":0,"duration":{"secs":1,"nanos":500}}}}`,
			wantRole:    model.ObservationRoleResult,
			wantSurface: true,
		},
		{
			name:        "item_completed Reasoning unsupported",
			line:        `{"type":"event_msg","payload":{"type":"item_completed","thread_id":"t1","turn_id":"u1","item":{"type":"Reasoning","summary":["hidden"]}}}`,
			wantRole:    model.ObservationRoleOther,
			wantSurface: false,
			wantUnsup:   adapter.UnsupportedReasoning,
		},
		{
			name:        "response_item message with forward-compatible metadata stays Other",
			line:        `{"type":"response_item","payload":{"type":"message","role":"assistant"},"metadata":{"client_authored":true,"user_input_order":1,"history_sequence":42,"sampled_through_sequence":99,"inherited_user_message":true}}`,
			wantRole:    model.ObservationRoleOther,
			wantSurface: true,
		},
		{
			name:        "response_item function_call",
			line:        `{"type":"response_item","payload":{"type":"function_call","name":"shell"}}`,
			wantRole:    model.ObservationRoleIntent,
			wantSurface: false,
		},
		{
			name:        "response_item function_call_output",
			line:        `{"type":"response_item","payload":{"type":"function_call_output","output":"ok"}}`,
			wantRole:    model.ObservationRoleResult,
			wantSurface: false,
		},
		{
			name:        "response_item reasoning unsupported",
			line:        `{"type":"response_item","payload":{"type":"reasoning","content":[]}}`,
			wantRole:    model.ObservationRoleOther,
			wantSurface: false,
			wantUnsup:   adapter.UnsupportedReasoning,
		},
		{
			name:    "non-response_item outer metadata rejected",
			line:    `{"type":"event_msg","payload":{"type":"user_message"},"metadata":{"client_authored":true}}`,
			wantErr: true,
		},
		{
			name:    "unknown top-level key rejected",
			line:    `{"type":"event_msg","payload":{"type":"user_message"},"extra":1}`,
			wantErr: true,
		},
		{
			name:    "response_item metadata non-object rejected",
			line:    `{"type":"response_item","payload":{"type":"message"},"metadata":"bad"}`,
			wantErr: true,
		},
		{
			name:    "corrupt JSON fails closed",
			line:    `{"type":"event_msg",`,
			wantErr: true,
		},
		{
			name:        "invalid timestamp -00:00 ignored without failing record",
			line:        `{"timestamp":"2026-10-18T12:00:00-00:00","type":"event_msg","payload":{"type":"user_message"}}`,
			wantRole:    model.ObservationRoleMessage,
			wantSurface: true,
			wantTime:    false,
		},
		{
			name:        "item_completed reversed key order still classifies UserMessage",
			line:        `{"type":"event_msg","payload":{"item":{"content":[{"text":"hello","type":"text"}],"id":"m2","type":"UserMessage"},"turn_id":"u1","thread_id":"t1","type":"item_completed"}}`,
			wantRole:    model.ObservationRoleMessage,
			wantSurface: true,
		},
		{
			name:        "item_completed whitespace-only UserMessage unsupported",
			line:        `{"type":"event_msg","payload":{"type":"item_completed","thread_id":"t1","turn_id":"u1","item":{"type":"UserMessage","id":"m3","content":[{"type":"text","text":"   \t\n"}]}}}`,
			wantRole:    model.ObservationRoleOther,
			wantSurface: false,
			wantUnsup:   adapter.UnsupportedUnknownRecordType,
		},
		{
			name:        "item_completed Reasoning unsupported even without thread_id",
			line:        `{"type":"event_msg","payload":{"type":"item_completed","item":{"type":"Reasoning"}}}`,
			wantRole:    model.ObservationRoleOther,
			wantSurface: false,
			wantUnsup:   adapter.UnsupportedReasoning,
		},
		{
			name:        "nanosecond timestamp ignored without failing record",
			line:        `{"timestamp":"2026-10-18T12:00:00.1234567Z","type":"event_msg","payload":{"type":"user_message"}}`,
			wantRole:    model.ObservationRoleMessage,
			wantSurface: true,
			wantTime:    false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := a.ClassifyRecord([]byte(tc.line))
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %+v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got.Role != tc.wantRole || got.SurfaceEligible != tc.wantSurface {
				t.Fatalf("got (role=%q, surface=%v), want (role=%q, surface=%v)",
					got.Role, got.SurfaceEligible, tc.wantRole, tc.wantSurface)
			}
			wantIsUnsup := tc.wantUnsup != adapter.UnsupportedNone
			if got.Unsupported != wantIsUnsup || got.UnsupportedReason != tc.wantUnsup {
				t.Fatalf("got unsupported=(%v,%q), want (%v,%q)",
					got.Unsupported, got.UnsupportedReason, wantIsUnsup, tc.wantUnsup)
			}
			if (got.EventTimeUS != nil) != tc.wantTime {
				t.Fatalf("got EventTimeUS=%v, wantTime=%v", got.EventTimeUS, tc.wantTime)
			}
			if got.SourceRole != model.SourceRoleImported {
				t.Fatalf("expected SourceRoleImported, got %q", got.SourceRole)
			}
		})
	}
}
