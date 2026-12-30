//! Records each decision in the audit log as it is made.

use std::time::{Instant, SystemTime};

use rego_rust::Value;

use crate::answer::Refused;
use crate::api::Work;
use crate::audit::Room;
use crate::decisions::{Asked, Decision, NotLogged, Told, effect};
use crate::events::{Event, Events, Outcome};

/// The number of decisions in a batch between two checks for room in the audit log's queues.
/// Once the records of a batch are large, each further decision is checked.
const LOOK_EVERY: usize = 32;

/// Returns the response that replaces a decision that can't be recorded.
fn unlogged(events: &Events, why: NotLogged) -> Refused {
    events.report(&Event::NotLogged(why));
    Refused::busy("The decision can't be logged, so it isn't given")
}

impl Work {
    /// Records a decision, if there is an audit log. If the settings require the record and
    /// the log can't take it, the client gets the returned error instead of the decision. If
    /// the settings allow it, records of a batch are omitted when the queues are full.
    pub fn record(
        &mut self,
        asked: Asked<'_>,
        input: Option<Value>,
        result: Result<Option<&Value>, Value>,
        told: Option<Told>,
    ) -> Result<(), Refused> {
        let events = &self.server.events;
        events.report(&Event::Decided(match &result {
            Ok(Some(_)) => Outcome::Defined,
            Ok(None) => Outcome::Undefined,
            Err(_) => Outcome::Failed,
        }));
        let (Some(audit), Some(id)) = (&events.audit, self.id) else {
            return Ok(());
        };
        // A batch checks regularly whether the queues have room. Once a record is omitted, the
        // rest of the batch is omitted too.
        let index = told.and_then(|told| told.index);
        if self.omitted > 0 {
            self.omitted += 1;
            return Ok(());
        }
        if index.is_some_and(|index| index % LOOK_EVERY == 0 || audit.is_large(self.copied)) {
            match audit.room(self.copied) {
                Room::Enough => {}
                Room::None => {
                    self.omitted += 1;
                    return Ok(());
                }
                Room::Stop => return Err(unlogged(events, NotLogged::Full)),
            }
        }
        self.timers.add("timer_server_handler_ns", self.ask.start);
        let effect = effect(&result, told.is_some());
        let (result, error) = match result {
            Ok(value) => (value.cloned(), None),
            Err(error) => (None, Some(error)),
        };
        let bundles = &self.world.policies.bundles;
        let mut decision = Decision {
            id,
            caller: self.ask.caller(),
            payer: self.server.payer(&self.ask.peer, self.ask.client.as_ref()),
            request: self.ask.number,
            asked,
            told,
            input,
            result,
            error,
            bundles: bundles
                .iter()
                .map(|bundle| (&*bundle.name, bundle.revision.as_deref()))
                .collect(),
            metrics: self.timers.0.clone(),
            at: SystemTime::now(),
            erased: Vec::new(),
            masked: Vec::new(),
        };
        // Masking has its own time limit, so that a slow decision can still be masked. All
        // records of the request share that limit. A client that disconnects doesn't cancel
        // the masks, because the record would then lack its content. Strict mode makes an
        // error in a built-in function fail the mask, so that a value that should be masked
        // isn't recorded.
        let most = self.server.config.decision_timeout;
        let end = *self.masks_end.get_or_insert_with(|| Instant::now() + most);
        let mut options = self.options.clone().with_deadline(end).with_strict(true);
        options.cancel = None;
        let is_shown = audit.wants.is_any();
        if !decision.mask(&self.world, &audit.labels, &options, is_shown) {
            return Ok(());
        }
        let revision = &self.world.policies.revision;
        let (record, bytes) = decision.into_record(audit, &self.server.buffers, effect, revision);
        self.copied = self.copied.saturating_add(bytes);
        audit
            .record(record)
            .map_err(|refused| unlogged(events, refused.into()))
    }

    /// Records in the audit log how many records of a batch were omitted.
    pub fn tell_omitted(&self) {
        if let (Some(audit), Some(id)) = (&self.server.events.audit, self.id)
            && self.omitted > 0
        {
            audit.omitted(self.ask.caller(), &id.to_string(), self.omitted);
        }
    }
}
