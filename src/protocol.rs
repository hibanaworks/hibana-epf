//! Read the compiled source used as input to execution-history checking.
use core::ops::Range;
use hibana::runtime::tap::{self, TapEvent};

mod audit;
mod custody;
mod delivery;
mod execution;
mod history;
mod interpret;
mod path;
mod prospective;
mod query;
mod routes;
mod unfolding;
mod weave;
mod word;
pub use audit::{Audit, AuditError, AuditStorage};
pub use custody::CustodyError;
pub use delivery::{Delivery, DeliveryError, RecordId};
pub use execution::{Acceptance, ExecutionError, ExecutionWitness};
pub use history::{HistoryError, SendCall};
pub use interpret::{ExecutionStorage, InterpretationError};
pub use path::{PathError, RouteChoice, SourcePath};
pub use routes::RouteHistoryError;
pub use unfolding::{Unfold, Unfolded, UnfoldingError};
pub use weave::{
    WeaveAuditError, WeaveCapacity, WeaveCut, WeaveCutEvidence, WeaveError, WeaveNode,
    WeaveSearchStorage, WeaveStorage, WeaveView, WeaveWitness,
};
pub use word::{SourcePoint, WordError};

/// A complete, structurally checked snapshot from `tap::projected`.
///
/// This borrows the original records and their validated scope index, including
/// source structure and immutable actor bindings. It holds no execution cursor
/// or current resource owners.
/// Checking this input does not establish that an execution followed it.
#[derive(Clone, Copy, Debug)]
pub struct Protocol<'a> {
    records: &'a [TapEvent],
    scope_index: &'a [usize],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RootedKey {
    scope: u16,
    owner: u8,
}

/// Static successes for one immutable original source, never a terminal cut.
/// The public path and its caller-owned execution storage remain unchanged.
struct RootedMemo<'p> {
    protocol: Protocol<'p>,
    successes: [Option<RootedKey>; 2],
}

impl<'p> RootedMemo<'p> {
    fn new(protocol: Protocol<'p>) -> Self {
        Self {
            protocol,
            successes: [None; 2],
        }
    }

    /// EPFOriginalCatalogueMemo proves success-only exact-key reuse. The sole
    /// production caller supplies the unchanged original rooted catalogue,
    /// on this queried protocol and key; FnOnce alone does not imply purity.
    fn check(
        &mut self,
        protocol: Protocol<'_>,
        scope: u16,
        owner: u8,
        evaluate: impl FnOnce() -> bool,
    ) -> bool {
        let same_source = core::ptr::eq(self.protocol.records, protocol.records)
            && core::ptr::eq(self.protocol.scope_index, protocol.scope_index);
        let key = RootedKey { scope, owner };
        if same_source && self.successes.contains(&Some(key)) {
            return true;
        }
        let answer = evaluate();
        if !same_source || !answer {
            return answer;
        }
        let span = |key: RootedKey| {
            let bounds = self
                .protocol
                .scope(key.scope)
                .expect("successful original catalogue has a scope");
            bounds.end - bounds.start
        };
        let replace = match self.successes {
            [None, _] => Some(0),
            [Some(_), None] => Some(1),
            [Some(first), Some(second)] => {
                let smallest = usize::from(span(first) > span(second));
                (span(self.successes[smallest].unwrap()) < span(key)).then_some(smallest)
            }
        };
        if let Some(index) = replace {
            self.successes[index] = Some(key);
        }
        true
    }
}

/// A malformed compiled snapshot or insufficient caller-supplied workspace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtocolError {
    /// The invalid record, or the position of the first missing local row.
    Record { index: usize },
    /// Section counts disagree with the supplied record count.
    Length { expected: usize, actual: usize },
    /// Workspace needs two words per scope marker and one bit per actor decision.
    Workspace { required: usize, actual: usize },
}

impl<'a> Protocol<'a> {
    /// Workspace words required by the snapshot's declared section sizes.
    /// This checks the headers and total length; `new` checks the section data.
    pub fn workspace_len(records: &[TapEvent]) -> Result<usize, ProtocolError> {
        let layout = Layout::read(records)?;
        Ok(2 * layout.scopes.len() + layout.actor_words())
    }

    /// Check a complete snapshot and retain its sorted scope index.
    ///
    /// Size `storage` with `workspace_len`. Both records and storage remain
    /// borrowed while the protocol is used. History checking uses separate
    /// temporary workspace; it does not rebuild this immutable index.
    ///
    /// The checks establish section boundaries, scope nesting, choice and actor
    /// references, initial issuance and the presence, direction and order of
    /// local rows. Actor bindings come from the compiled source; this does not
    /// independently prove their correspondence to the original Rust global.
    ///
    /// The index cannot be changed while a protocol still uses it.
    /// ```compile_fail
    /// use hibana::{runtime::tap::TapEvent};
    /// use hibana_epf::Protocol;
    /// fn overwrite(records: &[TapEvent], storage: &mut [usize]) {
    ///     let protocol = Protocol::new(records, storage).unwrap();
    ///     storage.fill(0);
    ///     let _ = protocol.records();
    /// }
    /// ```
    pub fn new(records: &'a [TapEvent], storage: &'a mut [usize]) -> Result<Self, ProtocolError> {
        let layout = Layout::read(records)?;
        let required = 2 * layout.scopes.len() + layout.actor_words();
        if storage.len() < required {
            return Err(ProtocolError::Workspace {
                required,
                actual: storage.len(),
            });
        }
        let (markers, rest) = storage[..required].split_at_mut(layout.scopes.len());
        let (groups, candidates) = rest.split_at_mut(layout.scopes.len());
        let choices = layout.check_scopes(records, markers, groups)?;
        layout.check_choices(records, markers, groups, choices)?;
        layout.check_issuance(records)?;
        layout.check_actors(records, markers, candidates)?;
        layout.check_rows(records, candidates)?;
        Ok(Self {
            records,
            scope_index: markers,
        })
    }

    /// The original complete snapshot, without copying or rewriting its rows.
    pub const fn records(&self) -> &'a [TapEvent] {
        self.records
    }
}

#[cfg(test)]
mod index_tests;

struct Layout {
    sources: Range<usize>,
    scopes: Range<usize>,
    choices: Range<usize>,
    bindings: Range<usize>,
    decisions: Range<usize>,
    initial: Range<usize>,
    locals: Range<usize>,
    key: u16,
    max_role: u8,
}

struct Scope {
    start: u32,
    split: Option<u32>,
    end: u32,
    first: usize,
    last: usize,
}

fn scope(records: &[TapEvent], markers: &[usize], group: usize) -> Scope {
    // The grouping pass checked the exact marker count and tags for this kind.
    let first = markers[group];
    let entry = records[first];
    let kind = entry.causal_key() >> 13;
    let count = match kind {
        0 => 4,
        1 => 2,
        2 => 3,
        _ => unreachable!(),
    };
    let last = markers[group + count - 1];
    Scope {
        start: entry.arg0(),
        split: (kind != 1).then(|| records[markers[group + 1]].arg0()),
        end: records[last].arg0(),
        first,
        last,
    }
}

fn has_scope(records: &[TapEvent], markers: &[usize], key: u16) -> bool {
    markers
        .binary_search_by_key(&key, |&index| records[index].causal_key())
        .is_ok()
}

fn check(condition: bool, index: usize) -> Result<(), ProtocolError> {
    if condition {
        Ok(())
    } else {
        Err(ProtocolError::Record { index })
    }
}

impl Layout {
    #[inline]
    fn checked(protocol: Protocol<'_>) -> Self {
        // Only `new` constructs Protocol, and both headers remain immutably
        // borrowed. Decode their checked sizes without validating them again.
        Self::headers(protocol.records[0], protocol.records[1])
    }

    #[inline]
    fn headers(program: TapEvent, role: TapEvent) -> Self {
        let mut end = 2;
        let mut section = |count| {
            let start = end;
            end += count;
            start..end
        };
        let events = (program.arg0() >> 16) as usize;
        Self {
            sources: section(events),
            scopes: section((program.arg0() & 0xffff) as usize),
            choices: section(role.arg0() as usize),
            bindings: section(if program.ts() & 0x1_0000 != 0 {
                events
            } else {
                0
            }),
            decisions: section((program.arg1() >> 16) as usize),
            initial: section((program.arg1() & 0xffff) as usize),
            locals: section(role.ts() as usize),
            key: program.causal_key(),
            max_role: role.arg1() as u8,
        }
    }

    fn actor_words(&self) -> usize {
        self.decisions.len().div_ceil(usize::BITS as usize)
    }

    fn path_scratch_words(&self, events: usize) -> Option<usize> {
        events
            .checked_mul(2)?
            .checked_add(self.initial.len())?
            .checked_add(self.choices.len())?
            .checked_add(usize::from(self.max_role) + 1)
    }

    fn query_words(&self, events: usize) -> Option<usize> {
        events.checked_mul(4)?.checked_add(
            self.path_scratch_words(events)?
                .checked_add(events)?
                .max(events.checked_mul(4)?),
        )
    }

    fn binary_words(events: usize) -> Option<usize> {
        events.saturating_sub(1).checked_mul(3)
    }

    fn source_index_words(events: usize) -> Option<usize> {
        Self::binary_words(events)?
            .checked_add(events.checked_mul(3)?)?
            .checked_add(events.saturating_sub(1).checked_mul(4)?)?
            .checked_add(1)
    }

    fn path_index_words(events: usize) -> Option<usize> {
        // A nonempty branching proof has at most events - 1 More nodes.
        // Each retains (proof, proof-leaf base, earlier enclosing More).
        // Two event permutations locate its innermost eligible More and rank.
        Self::source_index_words(events)?
            .checked_add(events.saturating_sub(1).checked_mul(3)?)?
            .checked_add(events.checked_mul(2)?)
    }

    fn path_words(&self, events: usize) -> Option<usize> {
        self.path_scratch_words(events)?
            .checked_add(events.checked_mul(2)?)?
            .checked_add(Self::path_index_words(events)?)
    }

    fn read(records: &[TapEvent]) -> Result<Self, ProtocolError> {
        if records.len() < 2 {
            return Err(ProtocolError::Length {
                expected: 2,
                actual: records.len(),
            });
        }
        let program = records[0];
        let role = records[1];
        check(
            program.id() == tap::PROJECTED_PROGRAM
                && matches!(program.ts(), 1 | 2 | 0x1_0001 | 0x1_0002),
            0,
        )?;
        check(
            role.id() == tap::PROJECTED_ROLE
                && role.causal_key() == program.causal_key()
                && role.ts() <= u32::from(u16::MAX)
                && role.arg0() <= u32::from(u16::MAX)
                && role.arg1() <= u32::from(u8::MAX),
            1,
        )?;
        let ownership = program.ts() & 0x1_0000 != 0;
        let decisions = (program.arg1() >> 16) as usize;
        let initial = (program.arg1() & 0xffff) as usize;
        check(ownership || (decisions == 0 && initial == 0), 0)?;
        check(
            decisions + 256 <= usize::from(u16::MAX) && initial <= 256,
            0,
        )?;
        let layout = Self::headers(program, role);
        if records.len() != layout.locals.end {
            return Err(ProtocolError::Length {
                expected: layout.locals.end,
                actual: records.len(),
            });
        }
        check(
            (layout.key >> 8) <= u16::from(layout.max_role)
                && (layout.key & 255) <= u16::from(layout.max_role),
            0,
        )?;
        Ok(layout)
    }

    fn check_scopes(
        &self,
        records: &[TapEvent],
        markers: &mut [usize],
        groups: &mut [usize],
    ) -> Result<usize, ProtocolError> {
        // Source minimum is immutable metadata. It does not turn a static
        // body slot into an executed visit or provide an entry/completion
        // certificate. Version-one bytes retain their original interpretation.
        let nullable_schema = records[0].ts() & 0xffff == 2;
        let mut boundary = 0;
        for (ordinal, index) in self.scopes.clone().enumerate() {
            let marker = records[index];
            let kind = marker.causal_key() >> 13;
            let tag = marker.arg1() & 3;
            check(
                marker.id() == tap::PROJECTED_SCOPE
                    && marker.ts() == ordinal as u32
                    && kind <= 2
                    && marker.arg1() < 16
                    && tag <= 2
                    && (marker.arg1() & 8 == 0 || (nullable_schema && kind == 1 && tag != 1))
                    && marker.arg0() >= boundary
                    && marker.arg0() as usize <= self.sources.len(),
                index,
            )?;
            boundary = marker.arg0();
            markers[ordinal] = index;
        }
        // A right child's enter can precede its parent's parallel split at
        // the same boundary. Group by identity before checking interval nesting.
        markers.sort_unstable_by_key(|&index| (records[index].causal_key(), index));
        let (mut at, mut count, mut choices) = (0, 0, 0);
        let mut nullable_seen = false;
        while at < markers.len() {
            let first = records[markers[at]];
            let mut end = at + 1;
            while end < markers.len() && records[markers[end]].causal_key() == first.causal_key() {
                end += 1;
            }
            let group = &markers[at..end];
            let kind = first.causal_key() >> 13;
            let valid = match kind {
                0 if group.len() == 4 => {
                    let [a, b, c, d] = [
                        records[group[0]],
                        records[group[1]],
                        records[group[2]],
                        records[group[3]],
                    ];
                    a.arg1() & 3 == 0
                        && b.arg1() == 2
                        && c.arg1() == a.arg1()
                        && d.arg1() == 2
                        && a.arg0() < b.arg0()
                        && b.arg0() == c.arg0()
                        && c.arg0() < d.arg0()
                }
                1 if group.len() == 2 => {
                    let minimum = first.arg1() & 8;
                    first.arg1() == minimum
                        && records[group[1]].arg1() == (minimum | 2)
                        && first.arg0() < records[group[1]].arg0()
                }
                2 if group.len() == 3 => {
                    first.arg1() == 0
                        && records[group[1]].arg1() == 1
                        && records[group[2]].arg1() == 2
                        && first.arg0() < records[group[1]].arg0()
                        && records[group[1]].arg0() < records[group[2]].arg0()
                }
                _ => false,
            };
            check(valid, markers[at])?;
            nullable_seen |= kind == 1 && first.arg1() & 8 != 0;
            groups[count] = at;
            count += 1;
            choices += usize::from(kind == 0);
            at = end;
        }
        check(nullable_schema == nullable_seen, 0)?;
        groups[..count].sort_unstable_by_key(|&group| {
            let range = scope(records, markers, group);
            (range.start, core::cmp::Reverse(range.end), range.first)
        });
        let mut depth = 0;
        for current in 0..count {
            let group = groups[current];
            let child = scope(records, markers, group);
            while depth != 0 {
                let parent = scope(records, markers, groups[groups.len() - depth]);
                if child.start >= parent.end {
                    depth -= 1;
                    continue;
                }
                check(
                    child.end <= parent.end
                        && child.first > parent.first
                        && child.last < parent.last
                        && parent
                            .split
                            .is_none_or(|split| child.end <= split || child.start >= split),
                    child.first,
                )?;
                break;
            }
            depth += 1;
            let slot = groups.len() - depth;
            groups[slot] = group;
        }
        Ok(choices)
    }

    fn check_choices(
        &self,
        records: &[TapEvent],
        markers: &[usize],
        keys: &mut [usize],
        count: usize,
    ) -> Result<(), ProtocolError> {
        check(count == self.choices.len(), 1)?;
        for (ordinal, index) in self.choices.clone().enumerate() {
            let row = records[index];
            check(
                row.id() == tap::PROJECTED_CHOICE
                    && row.ts() == ordinal as u32
                    && row.causal_key() >> 13 == 0
                    && has_scope(records, markers, row.causal_key())
                    && row.arg0() <= u32::from(self.max_role)
                    && row.arg1() <= 65536,
                index,
            )?;
            keys[ordinal] = usize::from(row.causal_key());
        }
        keys[..count].sort_unstable();
        check(
            keys[..count].windows(2).all(|pair| pair[0] < pair[1]),
            self.choices.start,
        )
    }

    fn check_issuance(&self, records: &[TapEvent]) -> Result<(), ProtocolError> {
        // The bitset covers the u8 logical-role domain, not current custody.
        let mut initial_roles = [0u64; 4];
        let mut resource_roles = [0u64; 4];
        let mut actor = self.key as u8;
        for (ordinal, index) in self.initial.clone().enumerate() {
            let row = records[index];
            check(
                row.id() == tap::PROJECTED_INITIAL_ACTOR
                    && row.ts() == ordinal as u32
                    && row.causal_key() == self.key
                    && row.arg0() <= u32::from(self.max_role)
                    && row.arg1() <= u32::from(self.max_role),
                index,
            )?;
            let role = row.arg0() as usize;
            let bit = 1u64 << (role % 64);
            check(initial_roles[role / 64] & bit == 0, index)?;
            initial_roles[role / 64] |= bit;
            if role == usize::from(self.key as u8) {
                actor = row.arg1() as u8;
            }
        }
        check(u16::from(actor) == self.key >> 8, 0)?;
        for (ordinal, index) in self.sources.clone().enumerate() {
            let row = records[index];
            let from = row.arg0() >> 24;
            let to = (row.arg0() >> 16) & 255;
            let payload = row.causal_key() >> 8;
            check(
                row.id() == tap::PROJECTED_SOURCE
                    && row.ts() == ordinal as u32
                    && row.causal_key() as u8 <= 1
                    && payload <= 1
                    && from <= u32::from(self.max_role)
                    && to <= u32::from(self.max_role),
                index,
            )?;
            if payload == 1 {
                check(
                    row.arg1() <= u32::from(self.max_role)
                        && row.arg1() != from
                        && row.arg1() != to,
                    index,
                )?;
                let role = row.arg1() as usize;
                resource_roles[role / 64] |= 1 << (role % 64);
            }
        }
        check(initial_roles == resource_roles, 0)
    }

    fn check_actors(
        &self,
        records: &[TapEvent],
        markers: &[usize],
        candidates: &mut [usize],
    ) -> Result<(), ProtocolError> {
        let actor = self.key >> 8;
        candidates.fill(0);
        let valid = |reference: u32, before: usize| {
            if reference < 256 {
                reference <= u32::from(self.max_role)
            } else {
                reference < before as u32 && reference != u32::from(u16::MAX)
            }
        };
        for (ordinal, index) in self.decisions.clone().enumerate() {
            let row = records[index];
            let reference = 256 + ordinal;
            check(
                row.id() == tap::PROJECTED_ACTOR_DECISION
                    && row.ts() == reference as u32
                    && row.causal_key() >> 13 == 0
                    && has_scope(records, markers, row.causal_key())
                    && valid(row.arg0(), reference)
                    && valid(row.arg1(), reference),
                index,
            )?;
            let belongs = contains_actor(row.arg0(), actor, candidates)
                || contains_actor(row.arg1(), actor, candidates);
            if belongs {
                candidates[ordinal / usize::BITS as usize] |= 1 << (ordinal % usize::BITS as usize);
            }
        }
        for (ordinal, index) in self.bindings.clone().enumerate() {
            let row = records[index];
            check(
                row.id() == tap::PROJECTED_BINDING
                    && row.ts() == ordinal as u32
                    && row.causal_key() == self.key
                    && valid(row.arg0(), 256 + self.decisions.len())
                    && valid(row.arg1(), 256 + self.decisions.len()),
                index,
            )?;
        }
        Ok(())
    }

    fn check_rows(&self, records: &[TapEvent], candidates: &[usize]) -> Result<(), ProtocolError> {
        let mut local = self.locals.start;
        for (ordinal, index) in self.sources.clone().enumerate() {
            let source = records[index];
            let from = source.arg0() >> 24;
            let to = (source.arg0() >> 16) & 255;
            let (sender, receiver) = if self.bindings.is_empty() {
                (from, to)
            } else {
                let binding = records[self.bindings.start + ordinal];
                (binding.arg0(), binding.arg1())
            };
            let actor = self.key >> 8;
            let send = contains_actor(sender, actor, candidates);
            let recv = contains_actor(receiver, actor, candidates);
            if from == to {
                check(send == recv, index)?;
                if send {
                    self.check_local(records, &mut local, ordinal, source, tap::PROJECTED_LOCAL)?;
                }
            } else {
                if send {
                    self.check_local(records, &mut local, ordinal, source, tap::PROJECTED_SEND)?;
                }
                if recv {
                    self.check_local(records, &mut local, ordinal, source, tap::PROJECTED_RECV)?;
                }
            }
        }
        check(local == self.locals.end, local)
    }

    fn check_local(
        &self,
        records: &[TapEvent],
        local: &mut usize,
        event: usize,
        source: TapEvent,
        direction: u16,
    ) -> Result<(), ProtocolError> {
        check(*local < self.locals.end, *local)?;
        let row = records[*local];
        let payload = if source.causal_key() >> 8 == 1 {
            256 | source.arg1()
        } else {
            0
        };
        check(
            row.id() == direction
                && row.ts() == (*local - self.locals.start) as u32
                && row.causal_key() == self.key
                && row.arg0() == ((event as u32) << 16 | (source.arg0() & 0xffff))
                && row.arg1() == ((source.arg0() & 0xffff_0000) | payload),
            *local,
        )?;
        *local += 1;
        Ok(())
    }
}

fn contains_actor(reference: u32, actor: u16, candidates: &[usize]) -> bool {
    if reference < 256 {
        reference == u32::from(actor)
    } else {
        let index = reference as usize - 256;
        candidates[index / usize::BITS as usize] & (1 << (index % usize::BITS as usize)) != 0
    }
}

impl Protocol<'_> {
    fn scope(&self, key: u16) -> Option<Scope> {
        let records = self.records;
        let group = self
            .scope_index
            .partition_point(|&index| records[index].causal_key() < key);
        let &first = self.scope_index.get(group)?;
        (records[first].causal_key() == key).then(|| scope(records, self.scope_index, group))
    }
}
