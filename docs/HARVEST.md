# Harvesting: spiders that keep reading

Code: `src/knitweb/ingest/harvest.py`. Tests: `tests/property/test_ingest_harvest.py`.

A harvesting spider reads three kinds of places and writes a **harvest record** for each reading:

| Source | What is read | What is recorded |
|---|---|---|
| `web` | One page at a time, after the host's robots rules | Address, author and publication time as the page states them, time of reading, hash of the bytes |
| `competition` | The public listing of a competition platform, through the platform's own API client | Name, opening date, category, metric, tags. No competition data, no notebooks of others |
| `book` | Old books under an open licence, part by part | Book, part number, author, year, hash of the part. A cursor remembers where reading stopped |

The record holds provenance only. The text travels as a blob addressed by `content_sha256`, and only
when the licence allows copying (`OPEN_LICENCES`); otherwise the record is a reference.

## Design rules

The shape follows the model of knowledge maps in
[The Making of Knowledge Maps](https://caminao.blog/the-fabric-of-knowledge-graphs-wip/) (Caminao):

- **Anchored identities.** `anchor_of(source, locator)` depends on the place only. A second reading,
  by the same or another spider, is a new record under the same anchor. Merging the work of two
  spiders therefore never splits or fuses identities by accident.
- **Epistemic dimension.** Each record is a `fact` (the source said this, then) or a `category`
  (a grouping the source uses). A harvester cannot write a `concept`: meaning shared across sources
  comes from curation and from the ontology, not from the spider that fetched the text. This keeps
  curation out of the hands of the same agents that consume the knowledge.
- **No timestamps on edges.** Time lives in the record (`published_at`, `retrieved_at`, whole
  seconds, UTC). The life cycle of a statement is carried by the verification state, not by dated
  edges.
- **Ontologies stay what they were.** A harvest record links to an ontology term by reference. It
  never rewrites the term.

## Politeness

`HostGate` is the only way to a host: one request in flight per host, a minimum interval between
requests (default 10 s), robots rules read before the first page, and a host that answers 403, 429
or 5xx is closed for an hour, doubling on every repeat up to a week. Rules that cannot be read
count as "stay out". There is deliberately no option to ignore any of this.

## Activity accounting

A harvest record is a claim by its harvester and earns nothing by itself. It enters the fabric as
`received` and moves to `sampled` and `final` through cooperative verification
(`docs/COOPERATIVE_VERIFICATION.md`). PLS for reading is accounted through the existing
proof-of-useful-work classes once a record is final; this module adds no issuance path.

## Not in this module yet

- The network fetcher and the spider's run loop (a job class in `pouw/`).
- The API client for competition listings and the catalogue of open-licence books.
- Extraction of terms and relations from the text into ontology references.
