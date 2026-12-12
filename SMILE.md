# SMILE Lens
Register a dedicated gateway with `from knitweb.lens.smile import SMILELens` and
`app.set_lens(SMILELens())`. Hosts with multiple lenses should dispatch by params.lens.
POST /interpret with {"query":"explain_relation","params":{"lens":"smile","node":"CID1","target":"CID2"}}.
Traversal is bidirectional, edges retain their original direction. Paths and embedding
neighbors show context only. For trace_fragment, explain_model, inspect_review,
trace_provenance, explain_molecule and find_contradictions supply node alone.
Fragment alternatives are mass hypotheses. Review records may be unscheduled drafts.
For compare_candidates pass spectrum, candidate_a and candidate_b CIDs.
Only explicit smile-claim records (spectrum, candidate, source, stance supports/opposes)
contribute. Use trusted, validated ChemField inputs. Claims are assertions with
uncalibrated uncertainty. No automatic ranking. Cache covers adjacency only.

Pass trusted_claims as an explicit allowlist of independently verified claim CIDs
to SMILELens. By default no claims contribute. The Lens rechecks content addresses
on every query. Context may contain untrusted records. Host limits default to
160000 nodes and 1100000 edges and apply after gateway snapshot creation.
