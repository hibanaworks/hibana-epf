//! Propose one uncommitted source-roll copy without changing the actual proof.
//! Every returned proposal still needs ordinary unfolding/path/word checking.
use super::{Head, Layout, Region, Unfold, Unfolded, generate::for_each_child, get};

pub(crate) struct Graft {
    pub steps: usize,
    pub boundary: usize,
    pub width: usize,
    pub query: usize,
}

impl Graft {
    pub fn map(&self, event: usize) -> usize {
        if event < self.boundary {
            event
        } else {
            event + self.width
        }
    }

    pub fn original(&self, event: usize) -> Option<usize> {
        if event < self.boundary {
            Some(event)
        } else {
            event
                .checked_sub(self.width)
                .filter(|&old| old >= self.boundary)
        }
    }
}

enum Cursor {
    Proof(usize),
    Source(Region),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Entry {
    Reentry,
    First,
}

fn append(steps: &mut [Unfold], used: &mut usize, step: Unfold) -> Option<usize> {
    let index = *used;
    *steps.get_mut(index)? = step;
    *used += 1;
    Some(index)
}

// Constructors preserve the changed child's position. Existing nonlocal
// insertion proofs remain valid untouched siblings; a new insertion through
// such a context needs its own proposal and is not guessed here.
fn constructor(tag: usize, child: usize, sibling: usize, right: bool) -> Unfold {
    let children = if right {
        [sibling, child]
    } else {
        [child, sibling]
    };
    match tag {
        0 => Unfold::Sequence(children),
        1 => Unfold::Parallel(children),
        2 => Unfold::Choice(children),
        3 => Unfold::Once(child),
        4 => Unfold::More(children),
        5 => Unfold::Independent(children),
        _ => unreachable!("source constructor tag"),
    }
}

/// Derive a structural proposal, then let the normal source checker decide.
/// The iterative stack has caller-derived capacity, with no recursion bound.
pub(crate) fn graft(
    source: Unfolded<'_, '_>,
    event: usize,
    retained: u16,
    steps: &mut [Unfold],
    workspace: &mut [usize],
) -> Option<Graft> {
    build(source, event, retained, steps, workspace, Entry::Reentry)
}

pub(super) fn build(
    source: Unfolded<'_, '_>,
    event: usize,
    retained: u16,
    steps: &mut [Unfold],
    workspace: &mut [usize],
    entry: Entry,
) -> Option<Graft> {
    // The ordinary graft starts from a real prior occurrence. Dormant padding
    // requires a separately checked first-entry witness, never this anchor.
    if source.dormant(event) != (entry == Entry::First) {
        return None;
    }
    let protocol = source.protocol;
    let layout = Layout::checked(protocol);
    let origin = usize::from(source.origin(event)?);
    let capacity = steps.len();
    let frames = workspace.get_mut(..3 * capacity)?;
    let mut used = source.steps.len();
    steps.get_mut(..used)?.copy_from_slice(source.steps);
    let mut cursor = Cursor::Proof(used.checked_sub(1)?);
    let mut base = 0usize;
    let mut depth = 0;
    let mut changed;
    let (boundary, width, query);
    loop {
        let region = match cursor {
            Cursor::Proof(proof) => get(source.rows, proof),
            Cursor::Source(region) => layout.canonical(protocol, region),
        };
        let head = layout.head(protocol, region)?;
        if let Head::Roll(body) = head
            && !region.rolled
            && protocol.records[layout.scopes.start + body.first - 1].causal_key() == retained
        {
            // Match the whole requested Roll invocation. A Dormant descendant
            // of an already active More would renumber old selected visits;
            // it is not an unused invocation and cannot be reused as first.
            if entry == Entry::First
                && !matches!(cursor, Cursor::Proof(proof) if matches!(source.step(proof), Unfold::Dormant))
            {
                return None;
            }
            let (old, old_count) = match cursor {
                Cursor::Proof(proof) => (proof, source.count(proof)),
                Cursor::Source(_) => (
                    append(steps, &mut used, Unfold::Source)?,
                    region.end - region.start,
                ),
            };
            let fresh = append(steps, &mut used, Unfold::Source)?;
            changed = append(steps, &mut used, Unfold::More([old, fresh]))?;
            boundary = base.checked_add(old_count)?;
            width = body.end - body.start;
            if !(body.start..body.end).contains(&origin) {
                return None;
            }
            query = boundary.checked_add(origin - body.start)?;
            source.event_count().checked_add(width)?;
            break;
        }
        let (tag, sibling, right, next, offset) = match cursor {
            Cursor::Proof(proof) => match source.step(proof) {
                Unfold::Source => {
                    cursor = Cursor::Source(region);
                    continue;
                }
                Unfold::Once(body) => (3, 0, false, Cursor::Proof(body), 0),
                step @ (Unfold::Sequence(children)
                | Unfold::Parallel(children)
                | Unfold::Choice(children)
                | Unfold::More(children)
                | Unfold::Independent(children)) => {
                    let right = event >= base + source.count(children[0]);
                    let side = usize::from(right);
                    let tag = match step {
                        Unfold::Sequence(_) => 0,
                        Unfold::Parallel(_) => 1,
                        Unfold::Choice(_) => 2,
                        Unfold::More(_) => 4,
                        Unfold::Independent(_) => 5,
                        _ => unreachable!(),
                    };
                    (
                        tag,
                        children[1 - side],
                        right,
                        Cursor::Proof(children[side]),
                        if right { source.count(children[0]) } else { 0 },
                    )
                }
                Unfold::Dormant
                | Unfold::After { .. }
                | Unfold::Alongside { .. }
                | Unfold::Before { .. }
                | Unfold::Between { .. }
                | Unfold::LiftChoice { .. } => return None,
            },
            Cursor::Source(_) => match head {
                Head::Message => return None,
                Head::Roll(body) => (3, 0, false, Cursor::Source(body), 0),
                Head::Sequence(children) | Head::Parallel(children) | Head::Choice(_, children) => {
                    let right = origin >= children[1].start;
                    let side = usize::from(right);
                    let sibling = append(steps, &mut used, Unfold::Source)?;
                    let tag = match head {
                        Head::Sequence(_) => 0,
                        Head::Parallel(_) => 1,
                        Head::Choice(_, _) => 2,
                        _ => unreachable!(),
                    };
                    (
                        tag,
                        sibling,
                        right,
                        Cursor::Source(children[side]),
                        if right {
                            children[0].end - children[0].start
                        } else {
                            0
                        },
                    )
                }
            },
        };
        let frame = frames.get_mut(3 * depth..3 * depth + 3)?;
        frame.copy_from_slice(&[tag, sibling, usize::from(right)]);
        depth += 1;
        base = base.checked_add(offset)?;
        cursor = next;
    }
    while depth != 0 {
        depth -= 1;
        let [tag, sibling, right] = frames[3 * depth..3 * depth + 3].try_into().ok()?;
        changed = append(
            steps,
            &mut used,
            constructor(tag, changed, sibling, right != 0),
        )?;
    }
    // Copying an old DAG leaves superseded ancestors unreachable. Remove only
    // those nodes and remap child indices; public unfolding checks every node.
    let mapped = &mut frames[..used];
    mapped.fill(usize::MAX);
    mapped[changed] = 0;
    for at in (0..used).rev() {
        if mapped[at] == usize::MAX {
            continue;
        }
        for_each_child(&mut steps[at], |child| mapped[*child] = 0);
    }
    let mut compact = 0;
    for at in 0..used {
        if mapped[at] == usize::MAX {
            continue;
        }
        let mut step = steps[at];
        for_each_child(&mut step, |child| *child = mapped[*child]);
        mapped[at] = compact;
        steps[compact] = step;
        compact += 1;
    }
    Some(Graft {
        steps: compact,
        boundary,
        width,
        query,
    })
}
