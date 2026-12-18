//! The task as a goal (`[session] goal`): an agent whose initialize
//! response advertises a goal control (`_meta.goal`, with a
//! `controlMethod` and the `set` and `clear` actions) is set one in the
//! task's turn, so that its own harness sends it back to work when it
//! stops before the task is done. Not before that turn: claude-agent-acp
//! runs a turn of its own for a goal set on an idle session, before the
//! task would be sent.
//!
//! The capability is read, never assumed by the agent's name: an agent
//! without it keeps the session's reminder alone. A goal is judged by a
//! model reading the conversation, so the session's check of the output
//! the run requires and its one reminder stay the authority; the goal
//! only spares the reminder where it works. Its turns are the task's
//! turn, raced against the run's limits as ever, and whatever model
//! requests its evaluation makes go through the run's inference proxy,
//! which counts them against the request cap.
//!
//! What stops an agent that names its own control method from having the
//! session send it something else, such as a `session/prompt`, is that
//! the method must be an ACP extension method: one whose name starts
//! with `_`.

use agent_client_protocol::UntypedMessage;
use agent_client_protocol::schema::v1::SessionId;
use serde_json::{Map, Value, json};

/// The `_meta` key of the capability.
const META_KEY: &str = "goal";
const CONTROL_METHOD_KEY: &str = "controlMethod";
const ACTIONS_KEY: &str = "actions";
const SET: &str = "set";
const CLEAR: &str = "clear";
/// What starts an ACP extension method's name.
const EXTENSION_PREFIX: char = '_';

/// The goal: what the task's brief asks, in the words of its hand-back.
pub const CONDITION: &str = "The task in this session's first prompt is done and \
                             `agentic-job handback check` was shown to exit 0, or the agent \
                             stopped early and recorded why in its hand-back.";

/// Harnesses cap a goal's condition; Claude Code's is 4,000 characters.
const MAX_CONDITION_CHARS: usize = 4000;

// Bytes, which bound characters from above.
const _: () = assert!(CONDITION.len() < MAX_CONDITION_CHARS);

/// The goal control an agent advertised.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Control {
    method: String,
}

impl Control {
    /// The control in an initialize response's META, if it advertises one
    /// the session can use.
    pub fn advertised(meta: Option<&Map<String, Value>>) -> Option<Self> {
        let goal = meta?.get(META_KEY)?;
        let method = goal.get(CONTROL_METHOD_KEY)?.as_str()?;
        let actions = goal.get(ACTIONS_KEY)?.as_array()?;
        let has = |action: &str| actions.iter().any(|a| a.as_str() == Some(action));
        (method.starts_with(EXTENSION_PREFIX) && method.len() > 1 && has(SET) && has(CLEAR)).then(
            || Self {
                method: method.to_owned(),
            },
        )
    }

    pub fn method(&self) -> &str {
        &self.method
    }

    /// The request that sets [`CONDITION`] as the goal of session SID.
    pub fn set(&self, sid: &SessionId) -> Result<UntypedMessage, agent_client_protocol::Error> {
        UntypedMessage::new(
            &self.method,
            json!({"sessionId": sid, "action": SET, "objective": CONDITION}),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn advertised() {
        let meta = |goal: Value| json!({"steering": {"supported": true}, "goal": goal});
        for (meta, method) in [
            // As claude-agent-acp 0.81.2 advertised it to every client.
            (
                meta(json!({"version": 1, "controlMethod": "_session/goal",
                            "actions": ["set", "clear"]})),
                Some("_session/goal"),
            ),
            (
                meta(json!({"controlMethod": "_x/goal", "actions": ["clear", "set", "pause"]})),
                Some("_x/goal"),
            ),
            // Without the actions the session needs.
            (
                meta(json!({"controlMethod": "_session/goal", "actions": ["set"]})),
                None,
            ),
            (meta(json!({"controlMethod": "_session/goal"})), None),
            // Not an extension method: never a request of ACP's own.
            (
                meta(json!({"controlMethod": "session/prompt", "actions": ["set", "clear"]})),
                None,
            ),
            (
                meta(json!({"controlMethod": "_", "actions": ["set", "clear"]})),
                None,
            ),
            (
                meta(json!({"controlMethod": 1, "actions": ["set", "clear"]})),
                None,
            ),
            (meta(json!(true)), None),
            // claude-agent-acp 0.88.0 offers it only to JetBrains AIR.
            (
                json!({"jetbrains": {"air": {"goal": {"controlMethod": "_session/goal",
                                                      "actions": ["set", "clear"]}}}}),
                None,
            ),
            (json!({}), None),
        ] {
            let control = Control::advertised(meta.as_object());
            assert_eq!(control.as_ref().map(Control::method), method, "{meta}");
        }
        assert_eq!(Control::advertised(None), None);
    }

    #[test]
    fn set_names_the_condition() {
        let control = Control {
            method: "_session/goal".to_owned(),
        };
        let request = control.set(&SessionId::new("s")).unwrap();
        assert_eq!(request.method, "_session/goal");
        assert_eq!(
            request.params,
            json!({"sessionId": "s", "action": "set", "objective": CONDITION})
        );
    }
}
