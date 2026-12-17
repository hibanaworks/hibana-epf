#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ $# != 0 ]]; then
  echo "usage: $0" >&2
  exit 2
fi
mkdir -p target/commit-observation-proof
out="$(mktemp -d "$PWD/target/commit-observation-proof/run.XXXXXXXX")"
printf 'Proof evidence: %s\n' "$out"
cargo +stable metadata --locked --format-version 1 > "$out/metadata.json"
manifest="$(jq -er '[.packages[] | select(.name == "hibana")] | if length == 1 then .[0].manifest_path else error("one resolved Hibana core is required") end' "$out/metadata.json")"
core="$(cd "$(dirname "$manifest")" && pwd -P)"
git -C "$core" rev-parse HEAD > "$out/core-git-base.txt"
git -C "$core" diff --binary HEAD > "$out/core-source.patch"
git rev-parse HEAD > "$out/epf-git-base.txt"
git diff --binary HEAD > "$out/epf-source.patch"
source "$core/.github/scripts/lib/protocol_model_inputs.sh"
shasum -a 256 proofs/CommitObservations.lean proofs/Capture.lean proofs/SendCalls.lean \
  proofs/DeliveryOrder.lean proofs/CaptureExecution.lean proofs/CompactSource.lean \
  proofs/CoownedResolverAudit.lean proofs/TemporaryResolverUnavailable.lean \
  proofs/ProspectiveResolverQuery.lean proofs/GroupingIdentityMerge.lean \
  proofs/SelectedConflictRefinement.lean proofs/SourceCutMaskCache.lean \
  proofs/EPFOriginalOwnerJoin.lean proofs/EPFLaterCertificateReuse.lean \
  proofs/EPFOriginalCatalogueMemo.lean proofs/EPFCheckedInterpretationHandoff.lean \
  proofs/EPFVisitEarlierReuse.lean \
  proofs/EPFConstructedOriginLookup.lean \
  proofs/EPFOriginalOrderIndex.lean \
  proofs/EPFAcceptedPrefixFilter.lean \
  proofs/EPFOriginalScopeOrder.lean \
  proofs/EPFObservedCutCache.lean \
  proofs/EPFOwnershipRejectionPrefix.lean \
  proofs/PreviewRefinementCandidate.lean \
  "$core/proofs/lean/Hibana/NullableLeafContext.lean" \
  "$core/proofs/lean/Hibana/NullableWithdrawalContext.lean" \
  "$core/proofs/lean/Hibana/NullableCrossPathHeads.lean" \
  src/protocol/unfolding/weave/execution/cut/admission.rs \
  src/protocol/unfolding/weave/execution/cut/admission_tests.rs \
  src/protocol/unfolding/weave/execution/cut/custody.rs \
  src/protocol/unfolding/weave/invocation.rs \
  src/protocol/unfolding/weave/execution.rs \
  src/protocol/unfolding/weave/tests.rs \
  src/protocol/unfolding/weave/tests/frontier.rs \
  src/protocol/unfolding/weave/tests/ownership_prune.rs \
  src/protocol/path/selection_tests.rs \
  src/protocol/unfolding/weave.rs \
  src/protocol/unfolding/weave/execution/cut/scope.rs \
  src/protocol/unfolding/weave/execution/cut/receipts.rs \
  src/protocol.rs src/protocol/path.rs src/protocol/unfolding.rs \
  src/protocol/unfolding/tests.rs \
  src/protocol/word.rs src/protocol/word/tests.rs \
  src/protocol/query.rs src/protocol/query/tests.rs src/protocol/prospective.rs \
  src/protocol/interpret.rs src/protocol/execution.rs \
  src/protocol/audit.rs src/protocol/weave.rs src/protocol/weave/search.rs \
  src/protocol/unfolding/weave/execution/cut.rs \
  src/protocol/unfolding/weave/execution/tests.rs \
  src/protocol/unfolding/weave/execution/cut/terminal.rs \
  src/protocol/unfolding/weave/execution/cut/controlled.rs \
  src/protocol/unfolding/weave/execution/cut/controlled_tests.rs \
  src/protocol/unfolding/weave/execution/cut/original.rs \
  src/protocol/unfolding/weave/execution/cut/original_tests.rs \
  Cargo.toml Cargo.lock tools/check_proofs.sh > "$out/source.sha256"
cp proofs/CommitObservations.lean "$out/CommitObservations.lean"
cp proofs/Capture.lean "$out/Capture.lean"
cp proofs/SendCalls.lean "$out/"
cp proofs/DeliveryOrder.lean "$out/"
cp proofs/CaptureExecution.lean "$out/"
cp proofs/CompactSource.lean "$out/"
cp proofs/CoownedResolverAudit.lean "$out/"
cp proofs/TemporaryResolverUnavailable.lean "$out/"
cp proofs/ProspectiveResolverQuery.lean "$out/"
cp proofs/GroupingIdentityMerge.lean "$out/"
cp proofs/SelectedConflictRefinement.lean "$out/"
cp proofs/SourceCutMaskCache.lean "$out/"
cp proofs/EPFOriginalOwnerJoin.lean "$out/"
cp proofs/EPFLaterCertificateReuse.lean "$out/"
cp proofs/EPFOriginalCatalogueMemo.lean "$out/"
cp proofs/EPFCheckedInterpretationHandoff.lean "$out/"
cp proofs/EPFVisitEarlierReuse.lean "$out/"
cp proofs/EPFConstructedOriginLookup.lean "$out/"
cp proofs/EPFOriginalOrderIndex.lean "$out/"
cp proofs/EPFAcceptedPrefixFilter.lean "$out/"
cp proofs/EPFOriginalScopeOrder.lean "$out/"
cp proofs/EPFObservedCutCache.lean "$out/"
cp proofs/EPFOwnershipRejectionPrefix.lean "$out/"
cp proofs/PreviewRefinementCandidate.lean "$out/"
cp "$core/proofs/lean/Hibana/NullableLeafContext.lean" "$out/"
cp "$core/proofs/lean/Hibana/NullableWithdrawalContext.lean" "$out/"
cp "$core/proofs/lean/Hibana/NullableCrossPathHeads.lean" "$out/"
hibana_protocol_population_inputs "$core" > "$out/core-source.sha256"
export CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0
export ELAN_TOOLCHAIN="$(cat "$core/proofs/lean/lean-toolchain")"
lean --version > "$out/lean-version.txt"
bash "$core/.github/scripts/lib/lean_audit_tool.sh" build-serial \
  "$core/proofs/lean" --native Hibana.SourceOccurrenceTrace Hibana.CoownedControllerHeadIndex Hibana.SourceBatchRounds Hibana.SourceBatchGrouping Hibana.NullableTerminalJoin Hibana.NullableCrossPathHeads Hibana.NullableProposalStorage
export LEAN_PATH="$core/proofs/lean/.lake/build/lib/lean"
bash "$core/.github/scripts/lib/supplemental_proofs_tool.sh" module \
  proofs/CommitObservations.lean 2>&1 | tee "$out/lean.log"
bash "$core/.github/scripts/lib/supplemental_proofs_tool.sh" module \
  proofs/Capture.lean 2>&1 | tee "$out/capture-lean.log"
bash "$core/.github/scripts/lib/supplemental_proofs_tool.sh" module \
  proofs/SendCalls.lean 2>&1 | tee "$out/send-calls-lean.log"
bash "$core/.github/scripts/lib/supplemental_proofs_tool.sh" module \
  proofs/DeliveryOrder.lean 2>&1 | tee "$out/delivery-order-lean.log"
bash "$core/.github/scripts/lib/supplemental_proofs_tool.sh" module-serial \
  "$out/CaptureExecution.lean" "$out/CaptureExecution.olean" 2>&1 | tee "$out/capture-execution-lean.log"
bash "$core/.github/scripts/lib/supplemental_proofs_tool.sh" module \
  proofs/CompactSource.lean 2>&1 | tee "$out/compact-source-lean.log"
bash "$core/.github/scripts/lib/supplemental_proofs_tool.sh" module-serial \
  "$out/CoownedResolverAudit.lean" "$out/CoownedResolverAudit.olean" 2>&1 | tee "$out/coowned-resolver-lean.log"
export LEAN_PATH="$out:$LEAN_PATH"
bash "$core/.github/scripts/lib/supplemental_proofs_tool.sh" module-serial \
  "$out/TemporaryResolverUnavailable.lean" "$out/TemporaryResolverUnavailable.olean" 2>&1 | tee "$out/temporary-unavailable-lean.log"
bash "$core/.github/scripts/lib/supplemental_proofs_tool.sh" module-serial \
  "$out/ProspectiveResolverQuery.lean" "$out/ProspectiveResolverQuery.olean" 2>&1 | tee "$out/prospective-query-lean.log"
bash "$core/.github/scripts/lib/supplemental_proofs_tool.sh" module-serial \
  "$out/GroupingIdentityMerge.lean" "$out/GroupingIdentityMerge.olean" 2>&1 | tee "$out/grouping-identity-merge-lean.log"
bash "$core/.github/scripts/lib/supplemental_proofs_tool.sh" module-serial \
  "$out/SelectedConflictRefinement.lean" "$out/SelectedConflictRefinement.olean" 2>&1 | tee "$out/selected-conflict-lean.log"
bash "$core/.github/scripts/lib/supplemental_proofs_tool.sh" module-serial \
  "$out/SourceCutMaskCache.lean" "$out/SourceCutMaskCache.olean" 2>&1 | tee "$out/source-cut-mask-lean.log"
bash "$core/.github/scripts/lib/supplemental_proofs_tool.sh" module-serial \
  "$out/EPFOriginalOwnerJoin.lean" "$out/EPFOriginalOwnerJoin.olean" 2>&1 | tee "$out/epf-original-owner-join-lean.log"
bash "$core/.github/scripts/lib/supplemental_proofs_tool.sh" module-serial \
  "$out/EPFLaterCertificateReuse.lean" "$out/EPFLaterCertificateReuse.olean" 2>&1 | tee "$out/epf-later-certificate-reuse-lean.log"
bash "$core/.github/scripts/lib/supplemental_proofs_tool.sh" module-serial \
  "$out/NullableLeafContext.lean" "$out/NullableLeafContext.olean" 2>&1 | tee "$out/nullable-leaf-context-lean.log"
bash "$core/.github/scripts/lib/supplemental_proofs_tool.sh" module-serial \
  "$out/NullableWithdrawalContext.lean" "$out/NullableWithdrawalContext.olean" 2>&1 | tee "$out/nullable-withdrawal-context-lean.log"
bash "$core/.github/scripts/lib/supplemental_proofs_tool.sh" module-serial \
  "$out/NullableCrossPathHeads.lean" "$out/NullableCrossPathHeads.olean" 2>&1 | tee "$out/nullable-cross-path-heads-lean.log"
bash "$core/.github/scripts/lib/supplemental_proofs_tool.sh" module-serial \
  "$out/EPFOriginalCatalogueMemo.lean" "$out/EPFOriginalCatalogueMemo.olean" 2>&1 | tee "$out/epf-original-catalogue-memo-lean.log"
bash "$core/.github/scripts/lib/supplemental_proofs_tool.sh" module-serial \
  "$out/EPFCheckedInterpretationHandoff.lean" "$out/EPFCheckedInterpretationHandoff.olean" 2>&1 | tee "$out/epf-checked-interpretation-handoff-lean.log"
bash "$core/.github/scripts/lib/supplemental_proofs_tool.sh" module-serial \
  "$out/EPFVisitEarlierReuse.lean" "$out/EPFVisitEarlierReuse.olean" 2>&1 | tee "$out/epf-visit-earlier-reuse-lean.log"
bash "$core/.github/scripts/lib/supplemental_proofs_tool.sh" module-serial \
  "$out/EPFConstructedOriginLookup.lean" "$out/EPFConstructedOriginLookup.olean" 2>&1 | tee "$out/epf-constructed-origin-lookup-lean.log"
bash "$core/.github/scripts/lib/supplemental_proofs_tool.sh" module-serial \
  "$out/EPFOriginalOrderIndex.lean" "$out/EPFOriginalOrderIndex.olean" 2>&1 | tee "$out/epf-original-order-index-lean.log"
bash "$core/.github/scripts/lib/supplemental_proofs_tool.sh" module-serial \
  "$out/EPFAcceptedPrefixFilter.lean" "$out/EPFAcceptedPrefixFilter.olean" 2>&1 | tee "$out/epf-accepted-prefix-filter-lean.log"
bash "$core/.github/scripts/lib/supplemental_proofs_tool.sh" module-serial \
  "$out/EPFOriginalScopeOrder.lean" "$out/EPFOriginalScopeOrder.olean" 2>&1 | tee "$out/epf-original-scope-order-lean.log"
bash "$core/.github/scripts/lib/supplemental_proofs_tool.sh" module-serial \
  "$out/EPFObservedCutCache.lean" "$out/EPFObservedCutCache.olean" 2>&1 | tee "$out/epf-observed-cut-cache-lean.log"
bash "$core/.github/scripts/lib/supplemental_proofs_tool.sh" module-serial \
  "$out/EPFOwnershipRejectionPrefix.lean" "$out/EPFOwnershipRejectionPrefix.olean" 2>&1 | tee "$out/epf-ownership-rejection-prefix-lean.log"
bash "$core/.github/scripts/lib/supplemental_proofs_tool.sh" module-serial \
  "$out/PreviewRefinementCandidate.lean" "$out/PreviewRefinementCandidate.olean" 2>&1 | tee "$out/preview-refinement-candidate-lean.log"
shasum -a 256 --check "$out/source.sha256" > "$out/source-check.log"
(cd "$core" && shasum -a 256 --check "$out/core-source.sha256") > "$out/core-source-check.log"
hibana_protocol_population_inputs "$core" > "$out/core-source-after.sha256"
cmp "$out/core-source.sha256" "$out/core-source-after.sha256"
echo "Observation proofs: every local theorem and axiom checked in all twenty-four supplemental modules and all three shared-core policy modules"
