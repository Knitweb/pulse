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
