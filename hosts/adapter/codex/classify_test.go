package codex

import (
	"testing"

	"evertrace/core/model"
	"evertrace/hosts/adapter"
)

func TestClassifyRecordClosedMatrix(t *testing.T) {
	t.Parallel()
	a := New()
	defer a.Close()
	if a.AllowCorruptLineGaps() {
		t.Fatal("Codex must have AllowCorruptLineGaps() == false")
	}

	for _, tc := range []struct {
		name, line              string
		wantErr, surf, wantTime bool
		role                    model.ObservationRole
		unsup                   adapter.UnsupportedRecordReason
	}{
		{"session_meta", `{"timestamp":"2026-10-18T12:00:00.123Z","type":"session_meta","payload":{"id":"019d0000-0000-7000-8000-000000000001"}}`, false, false, true, model.ObservationRoleStateProbe, ""},
		{"turn_context", `{"type":"turn_context","payload":{"cwd":"/repo"}}`, false, false, false, model.ObservationRoleStateProbe, ""},
		{"user_message", `{"timestamp":"2026-10-18T12:00:00Z","type":"event_msg","payload":{"type":"user_message","message":"hello"}}`, false, true, true, model.ObservationRoleMessage, ""},
		{"agent_message", `{"type":"event_msg","payload":{"type":"agent_message","message":"hi"}}`, false, true, false, model.ObservationRoleMessage, ""},
		{"item_completed_user", `{"type":"event_msg","payload":{"type":"item_completed","thread_id":"t1","turn_id":"u1","item":{"type":"UserMessage","id":"m1","content":[{"type":"text","text":"hello","text_elements":[{"byte_range":{"start":0,"end":5},"placeholder":null}]}]}}}`, false, true, false, model.ObservationRoleMessage, ""},
		{"item_completed_agent", `{"type":"event_msg","payload":{"type":"item_completed","thread_id":"t1","turn_id":"u1","completed_at_ms":1000,"item":{"type":"AgentMessage","id":"a1","content":[{"type":"Text","text":"done"}],"phase":"final_answer","delivery":"async","future_field":true}}}`, false, true, false, model.ObservationRoleMessage, ""},
		{"item_completed_cmd", `{"type":"event_msg","payload":{"type":"item_completed","thread_id":"t1","turn_id":"u1","item":{"type":"CommandExecution","id":"c1","command":["go","test"],"cwd":"/repo","parsed_cmd":[],"source":"agent","status":"completed","exit_code":0,"duration":{"secs":1,"nanos":500}}}}`, false, true, false, model.ObservationRoleResult, ""},
		{"item_completed_reasoning", `{"type":"event_msg","payload":{"type":"item_completed","thread_id":"t1","turn_id":"u1","item":{"type":"Reasoning","summary":["hidden"]}}}`, false, false, false, model.ObservationRoleOther, adapter.UnsupportedReasoning},
		{"response_item_msg_meta", `{"type":"response_item","payload":{"type":"message","role":"assistant"},"metadata":{"client_authored":true,"user_input_order":1,"history_sequence":42,"sampled_through_sequence":99,"inherited_user_message":true}}`, false, true, false, model.ObservationRoleOther, ""},
		{"response_item_call", `{"type":"response_item","payload":{"type":"function_call","name":"shell"}}`, false, false, false, model.ObservationRoleIntent, ""},
		{"response_item_output", `{"type":"response_item","payload":{"type":"function_call_output","output":"ok"}}`, false, false, false, model.ObservationRoleResult, ""},
		{"response_item_reasoning", `{"type":"response_item","payload":{"type":"reasoning","content":[]}}`, false, false, false, model.ObservationRoleOther, adapter.UnsupportedReasoning},
		{"outer_meta_rejected", `{"type":"event_msg","payload":{"type":"user_message"},"metadata":{"client_authored":true}}`, true, false, false, "", ""},
		{"unknown_top_key", `{"type":"event_msg","payload":{"type":"user_message"},"extra":1}`, true, false, false, "", ""},
		{"meta_non_object", `{"type":"response_item","payload":{"type":"message"},"metadata":"bad"}`, true, false, false, "", ""},
		{"corrupt_json", `{"type":"event_msg",`, true, false, false, "", ""},
		{"invalid_ts_neg_zero", `{"timestamp":"2026-10-18T12:00:00-00:00","type":"event_msg","payload":{"type":"user_message"}}`, false, true, false, model.ObservationRoleMessage, ""},
		{"item_completed_reversed", `{"type":"event_msg","payload":{"item":{"content":[{"text":"hello","type":"text"}],"id":"m2","type":"UserMessage"},"turn_id":"u1","thread_id":"t1","type":"item_completed"}}`, false, true, false, model.ObservationRoleMessage, ""},
		{"item_completed_ws_user", `{"type":"event_msg","payload":{"type":"item_completed","thread_id":"t1","turn_id":"u1","item":{"type":"UserMessage","id":"m3","content":[{"type":"text","text":"   \t\n"}]}}}`, false, false, false, model.ObservationRoleOther, adapter.UnsupportedUnknownRecordType},
		{"item_completed_reasoning_no_tid", `{"type":"event_msg","payload":{"type":"item_completed","item":{"type":"Reasoning"}}}`, false, false, false, model.ObservationRoleOther, adapter.UnsupportedReasoning},
		{"invalid_ts_nanos", `{"timestamp":"2026-10-18T12:00:00.1234567Z","type":"event_msg","payload":{"type":"user_message"}}`, false, true, false, model.ObservationRoleMessage, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := a.ClassifyRecord([]byte(tc.line))
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %+v", got)
				}
				return
			}
			wantIsUnsup := tc.unsup != adapter.UnsupportedNone
			if err != nil || got.Role != tc.role || got.SurfaceEligible != tc.surf ||
				got.Unsupported != wantIsUnsup || got.UnsupportedReason != tc.unsup ||
				(got.EventTimeUS != nil) != tc.wantTime || got.SourceRole != model.SourceRoleImported {
				t.Fatalf("got (%+v, %v)", got, err)
			}
		})
	}
}
