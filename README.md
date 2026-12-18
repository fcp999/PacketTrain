# PacketTrain

Browser animation of TCP streams from PCAP and PCAPNG files. Packet timestamps,
sizes, flags, duplicate ACKs, SACK blocks, and retransmission indicators come
from TShark. The app compares the two handshake legs to infer whether a capture
was taken near the client or server. If that is ambiguous, choose the capture
point manually. RTT uses the long handshake leg when classification is clear,
or TShark's ACK RTT samples as a fallback. You can override RTT in the UI.

The stream menu also classifies **traffic patterns** from payload direction,
volume, timing, and turn-taking: bulk download/upload, periodic polling,
interactive exchange, sparse notifications, request/response, and control-only
connections. Each label includes its evidence and confidence. A bulk download
pattern does not prove a file transfer; encrypted video or another large
response can look similar. The classifier does not inspect payload contents.

## Capture timing

The center of each packet crosses the vertical capture line at its timestamp
relative to the first packet in this stream. **Step capture** moves in capture
order, including records that share a timestamp. Δ is measured from the previous
record in this stream. Selecting a packet also positions it at the line.

For a matched handshake, the SYN to SYN-ACK gap bounds the round trip from
the capture point to the server. The SYN-ACK to ACK gap bounds the round trip
to the client. Auto divides the estimated one-way flight in proportion to
these gaps. For example, 20 ms followed by 1 ms puts the line 1/21 of the
way from the client. The line represents a fraction of delay, not distance.
Both gaps can include processing. Exact location and one-way delays remain
unknown.

Animation RTT is limited to the sum of the two gaps so replies cannot precede
their triggering handshake packets. If RTT is unavailable that sum supplies
the playback estimate. Manual side preferences stay within the same bounds.
Without a matched handshake the model uses the selected or inferred endpoint
and needs an RTT. The bounce chart uses the same timing when available.
These constraints apply to the handshake. Variable delays later in the
connection can still differ from the fixed estimate.

## HTTPS / TLS view

When TShark sees a TLS ClientHello or ServerHello in a TCP stream, the flow
page shows visible handshake milestones, offered SNI and ALPN, the negotiated
TLS version, key-exchange group, cipher suites offered versus selected, a
strength rating, TLS alerts, and JA3/JA3S/JA4 fingerprints when TShark exposes
them. If the Certificate handshake is readable (TLS 1.2 and below), the leaf
certificate's subject, issuer, key size, validity dates, days to expiry at
capture and now, SANs and self-signed status are shown. Certificate expiry and
identity are not visible for TLS 1.3, which encrypts the Certificate message.
ClientHello to ServerHello is an observed
interval: at a client-side capture it includes the network round trip and
server handling; near the server it mostly reflects server handling. The
ServerHello to first server ciphertext interval is an encrypted-handshake
phase estimate, not a pure key-exchange timer.

The encrypted behavior label describes traffic shape, such as bulk download,
upload, periodic polling, or interactive exchange. It cannot reveal the HTTP
method, URL, status, file type, or an exact request boundary. TLS 1.3 encrypts
most handshake messages; its first ciphertext records can contain handshake
traffic. SNI can be absent or protected by ECH, and the ClientHello ALPN list
is an offer, not proof of the protocol selected. Captures that begin after the
hello show no TLS card.

## Encrypted exchange analysis

The Encrypted exchanges panel uses unique TCP sequence bytes, directional
payload turns and decoded outer TLS type 23 evidence. It estimates request-like
and response-like flights, observed wait, response span, bytes and possible
periodic cadence. First ciphertext flights in each direction are excluded if
a hello is visible, conservatively discarding potential encrypted handshake
traffic (and possibly early real application data). Pure ACKs and duplicate
sequence bytes do not count. Same-direction flights separated by idle time
are coalesced to avoid treating paced transfers as multiple requests.
The table includes median/P95/P99, robust slow-outlier candidates (at least five
samples), and a histogram. Click a row to highlight its time interval across
the existing graphs and packet/bounce views. Client-side service estimate is
observed wait minus the selected RTT, floored at zero; near server it is the
observed wait, and unknown capture side yields no estimate.

These are not decrypted HTTP transactions. HTTP/2 stream multiplexing, TLS 1.3
encrypted handshakes, tickets and alerts, unobserved retransmissions and capture
slicing can invalidate inference. Confidence is never higher than moderate;
h2 offered (not proof of negotiation) lowers confidence. Statistics describe
inferred exchanges, not application SLA measurements. The last response has an
open end if no next client turn was observed.

## Capture integrity and outstanding bytes

The Capture integrity card links to sample frames for missing handshake
evidence, one-sided visibility, truncation, sequence gaps, decreasing
timestamps and payloads larger than the peer's advertised MSS. A gap can
reflect reordering or missing capture records. Oversized records can reflect
offload. These checks cannot establish that a capture is complete.

Detailed flows, comparison and fingerprint matching infer roles from the
initial SYN, then SYN-ACK, then a TLS hello. Without these signals the first
sender is a tentative client. The native index has its own summary labels.

Outstanding bytes count distinct observed payload still awaiting cumulative
acknowledgment. Stale ACKs cannot reopen data and SACK does not remove bytes.
The TCP accounting panel unwraps sequence numbers relative to the observed
send frontier. Gaps of half the sequence space or more are ambiguous.

## Capture priorities and retransmission forensics

Capture priorities shows up to ten streams with nonzero scores. Select a
stream number to inspect it. Totals are review priorities, not loss estimates.
Ties use the lowest stream ID. The indexer counts header observations during
the normal scan. The fallback reader uses the same rules on decoded records.

| Observation | Points | Maximum |
| --- | ---: | ---: |
| Initiating SYN without a visible SYN-ACK or data | 5 | 5 |
| Additional initiating SYN | 3 | 9 |
| Additional SYN-ACK | 2 | 6 |
| Zero-window ACK excluding SYN | 4 | 12 |
| Payload beginning below that sender's highest observed end sequence | 2 | 10 |
| Any RST | 2 | 2 |

Sequence comparisons use modular 32-bit arithmetic. Reordering, duplicate
capture records, limited visibility and midstream starts can affect ranking.
A reset can be normal. The index schema changed to version 5. Existing
captures build a new index on first use. Previous cache directories remain.

The retransmission panel groups identical repeated payload ranges by sender
and whether a covering cumulative ACK was already observed. It shows the
longest 100 groups and links to the original with the largest observed
overlap, up to eight repeats, nearby reverse ACK evidence and the first
covering ACK. Partial overlap can include new data. A possible timeout uses
TShark's RTO field when available. Neither that field nor a long delay proves
the sender's timer fired. Duplicate ACKs and SACKs between original and retry
are context, not proof of causation.

Original-to-ACK time includes transit and normal acknowledgment delay.
Missing originals, earlier ACKs and missing ACKs leave that field blank.
Intervals can overlap, so adding them would overstate elapsed recovery time.

Smart and Fast evaluate the two-second skip threshold using the 30× teaching
clock and the selected multiplier. The player reserves one estimated flight
at both edges and skips only if the remaining gap still meets the threshold.
Faithful mode never skips. Select a gap on the bounce chart to expand it.

## What-if simulator

Choose a payload direction or an inferred exchange response. Compare two
scenarios with the same payload size. Try 1 MiB, 20 ms RTT, 65,536 B receive
window, 100 Mbps and 2,000 ms server delay, then try the 10× link preset.
Change one factor at a time to see which change saves the most time.

The browser models one small request and a fresh TCP response on an established
connection. Flights double until limited by the receive window or link. The
loss estimate assumes independent segment losses, geometric retries and one
extra RTT per affected flight. It omits congestion backoff, timeout behavior,
handshake costs and competing traffic. Retransmissions do not establish a
loss probability. Stream totals model a single transfer, even for multiplexed
traffic. Reset restores capture inputs and labeled defaults.

## TCP time and throughput

Select a stream and click **Inspect longest** in a time category to select
its longest uninterrupted span in the graphs and packet views. Each instant
from the first to the last observed frame counts once. Overlap priority is
zero-window advertisements, completed TCP setup, visible ClientHello to
ServerHello, opposite-direction payload turns, then same-direction payload
gaps up to 200 ms. Other time stays unclassified. Intervening pure ACKs do
not split a payload turn. A turn can include path delay, endpoint processing
or idle time, and does not establish a transaction boundary. Reversed
timestamps suppress the breakdown and goodput estimates.

Each sender's observed goodput uses unique captured payload over the whole
stream duration. The window model uses the median advertised peer window
on ACKs between the sender's first and last payload records. It requires
both SYNs to assess scaling. Adjust the modeled link speed and RTT to compare
the bandwidth-delay product with that window. A possible receive-window
limit requires at least three samples, two window-full markers and a positive
median below the modeled bandwidth-delay product. These thresholds are
heuristics. Click an evidence button to inspect its first frame.

## Diagnostic workspace

Evidence-based diagnosis combines observed zero windows, retransmission indicators,
ACK RTT spread and long encrypted response waits. Suspicions are not probabilities
or proof of fault location. Exchange fingerprints group approximate request/response
byte sizes (25% logarithmic buckets), not actual operation names. Capture-wide
activity uses flow lifetimes on a common capture clock, with a client filter and
clickable flow bars. Indexed Ethernet PCAPs use the flow manifest without TShark.

## Instructor mode

Open **Instructor mode** to hide analysis and stream labels. Choose an event
or step through every captured packet. Use the previous six records to predict
the next sender, flags, sequence and acknowledgment. **Play to question**
animates the lead-in when RTT and capture position are available. Long
lead-ins accelerate. Capture order determines the answer even if modeled
departures overlap. Reveal the packet for a Wireshark filter and an annotated
SVG ladder suitable for slides. Arrow spacing is illustrative.

Select a packet before opening the lesson to bookmark that frame, or save a
teaching note after revealing an answer. Use **Bookmarks** to replay them
in capture order. Export the JSON to share with another instructor using the
same capture filename and stream. Imports preserve existing notes. Matching
uses stream metadata and boundary frames, not a capture checksum. JSON
contains the filename, stream identifiers and notes. Bookmarks stay in local
browser storage unless exported. Exit the lesson to switch streams.

## Dependency waterfall

Choose a client-to-server payload wait or the full TCP stream. The selector
lists the 100 longest positive gaps from the last client payload to the next
server payload, skipping flagged retransmissions. Select **From server**
to investigate possible downstream calls, **From client** to see parallel
client connections, or **Both**. Build the waterfall and open a row in a
new tab to inspect its packets. **Inspect interval** selects the original
interval on the conversation charts.

The waterfall clips TCP lifetimes to the interval and counts overlapping
time only once. Parallel time requires at least two matching lifetimes.
The amber bar marks the longest gap without any matching lifetime.
Metrics cover all matches. At most 100 rows are displayed, prioritizing
connections starting in the interval and then longer overlaps. Single
records are markers with zero duration. Indexed captures use manifest
metadata without a TShark pass. Other captures use the activity reader.

Client and server roles can be inferred, particularly in partial traces.
A shared address can represent many users or services. Connection lifetimes
include idle time. TLS handshakes, pooled connections, multiplexing and
missing traffic limit what timing alone can tell you. Overlap cannot
establish which request triggered another or measure backend processing time.

## Compare captures

1. Load a stream in capture A and choose a second file under **Compare captures**.
2. Select which endpoint is nearer A. Choose **Find matching streams** or
   enter a B stream ID directly. Search ranks eligible streams by endpoints,
   payload volume and duration, then checks up to five using raw TCP evidence.
   When several streams look alike, try another B stream manually.
3. Compare the candidate. Select a point on the directional timing graph
   to locate its pair in the four-column ladder. Select an A frame to inspect
   it locally or a B frame to open the peer stream in a new tab.

Matching uses unique direction, raw sequence and ACK numbers, length and
flags. A midstream B capture may be reoriented when reverse signatures provide
stronger evidence. Packet correlation requires bidirectional matches and
either three independent header matches with SYN or ACK evidence or both
handshake legs. Conflicting handshake sequences, consistently conflicting
TCP timestamps or insufficient matches lead to a behavior-only comparison.
Independent connections to the same TLS service can resemble proxy legs.
Neither proxying nor NAT can be established from these indicators alone.

Sequence coverage merges overlapping payload ranges and tolerates different
segment sizes. It compares sequence space without verifying payload contents.
Conflicting wrap anchors suppress byte comparisons. Up to 20 missing pieces
per side and direction are listed. Repeated raw ranges are shown separately
(up to 100 groups), with unique TCP timestamp matches when available. Verify
capture completeness, offload and timing before attributing missing data to
loss. Ambiguous signatures never contribute to the timing graph.

**Clock alignment.** Supply a known constant B-minus-A offset in milliseconds
when available. Otherwise, at least three exact pairs per direction and
consistent bounds are needed for automatic alignment. Forward deltas bound
the offset from above, reverse deltas from below. The midpoint assumes
symmetric minimum transit times. The estimate may be biased by asymmetric
paths, buffering or incorrect capture order. With 12 or more samples per
direction, the first and last quartiles must be separated by at least ten
seconds to estimate drift. Trends must agree within 20 ppm and each be
within 500 ppm. Shared delay trends can look like drift. Manual offsets
disable drift correction. When alignment fails, the graph displays raw
signed B-minus-A deltas. The ladder is schematic and sampled independently
in each direction. The capture size limits still apply.

## Performance baseline

Under **Compare captures**, choose a known-good Capture B. **Find baseline
in B** compares A to B streams with the same inferred server address and port
and half to twice the observed TCP payload bytes. A zero-byte stream matches
other zero-byte streams. Within one capture A is excluded. Relax either
filter when appropriate for a server pool or changing workload.

The table shows A minus each reference median. The nearest-rank 95th
percentile appears at 20 or more observations. Example buttons select
actual B streams by lifetime rank. With an even sample the lower middle
example may differ from the numeric median. **Use Stream B directly**
bypasses the filters. The detailed comparison uses independent capture
estimates and the same timing categories as the stream analysis.

A shared port can cover many applications. TCP lifetimes include idle time
and may be cut short by capture boundaries. Payload totals include repeated
bytes. Different capture positions, user behavior and workloads can change
these measurements. Missing evidence displays as N/A.

## Root-cause leads

Select a stream to see the strongest lead for each relevant area. Click the
time range to inspect the chart or a frame to open the packet. The report
includes the same ranking, alternative explanations and next checks.

The order is an investigation priority. A one-sided trace or reversed
timestamps block attribution. Otherwise, observed receiver constraints
rank above corroborated TCP recovery, possible explanations and capture
cautions. Longer evidence intervals break ties. These intervals may overlap.
No score estimates the probability of fault or the time a fix would save.

* **Client and server** use the endpoint advertising zero receive space.
  A long turn is a weaker clue. The longest turn per direction must reach
  250 ms and at least four estimated RTTs when available. Tentative roles,
  missing segments, truncation and overlapping transport signals limit
  attribution. Client pauses can reflect user behavior.
* **Network** covers recovery and variable ACK timing. Duplicate ACK or
  SACK evidence before a repeat and a subsequent ACK strengthen recovery
  evidence. Reordering and capture gaps can mimic loss. Already acknowledged,
  DSACK-associated and flagged spurious repeats are excluded as loss leads.
* **Capture quality** highlights visibility and timing limitations.
  The Capture integrity panel retains the full list.

## Troubleshooting reports

Load a stream and open **Export troubleshooting report** above the analysis
panels. Add optional analyst notes. **Download HTML** saves a self-contained
report that opens offline. **Preview / print PDF** opens the same report in
another tab. Use the browser print dialog to save a PDF.

Metrics and findings cover the full stream, independent of playback overrides.
The ladder focuses on the selected frame, then a selected interval, then the
longest client-to-server turn if available. It shows up to eight records and
marks omitted records. Frame filters refer to the original capture. Reports
include up to ten entries per evidence section and three recovery groups.

The report is built in the browser. Packet contents, reassembled payloads
and decoded application names are excluded. Filenames, IP addresses and ports
require opting in. Review free-text notes and TCP metadata before sharing.
Changing streams clears the notes and resets the identity option.

## Run with Docker

```bash
git clone https://github.com/fcp999/PacketTrain.git
cd PacketTrain
PCAP_PATH=/absolute/path/to/your/pcaps docker compose up -d --build
```

Open `http://YOUR-SERVER:8088`. Place `.pcap`, `.pcapng`, or `.cap` files directly
in the mounted directory. Click **Refresh files** after adding them. The mount
is read-only, and the app needs no packet-capture privileges. The container
runs as an unprivileged user, so the PCAP files must be readable by it.

Change the host port in `compose.yaml` if 8088 is occupied. A reverse proxy
can forward ordinary HTTP requests to the published port; WebSockets are not
required.

## Indexed large captures

Classic Ethernet `.pcap` files are indexed in the background before TShark is
invoked. The read-only source is scanned once into a persistent Docker volume;
only the selected TCP connection is then materialized into a temporary PCAP for
detailed analysis. The browser reports indexing progress and preserves original
source frame numbers for packet and payload views.

The index stores 32 bytes per TCP packet plus a small SQLite flow manifest. A
795 MiB, six-million-packet lab capture produced a 185 MiB index in about two
seconds from a warm filesystem cache. Subsequent small-flow extraction took a
few milliseconds, followed by TShark's approximately 250 ms startup cost.

Build and verify the indexer with the system Rust toolchain:

```bash
cd indexer
cargo test --locked
cargo build --release --locked
PYTHONPATH=.. python3 -m pytest ../tests/test_indexer_integration.py -q
```

`tests/test_indexer_integration.py` indexes the 40-packet edge-case fixture with
the release binary, checks the six-flow manifest and zero-window count, and
confirms each extracted flow contains exactly its own frames. The tests skip
when the binary has not been built.

`MAX_PACKETS` now applies to the selected flow on this indexed path rather than
to the whole capture. A single connection over that limit is rejected before
TShark starts. Classic PCAP and PCAPNG captures (multiple interfaces/sections, EPB/SPB/PB
records, per-interface timestamp resolution) use the same index. Non-Ethernet
link types are skipped because TCP parsing requires Ethernet framing; those
captures still use the existing TShark fallback. The named
`packettrain-cache` volume can be removed to invalidate all indexes.

## HTTP file recovery

The initial conversation payload preview is 5,000 **bytes** (one display
character per byte in ASCII mode). Choose **Extract HTTP files** in the Payload
panel to recover complete successful GET response bodies from the selected
plaintext HTTP/1.0 or HTTP/1.1 stream. The result lists a suggested filename
(from Content-Disposition or the request URL), size, media type, and SHA-256.
Click a filename to save the binary attachment. No request is made to the
original server. TCP retransmissions are deduplicated, chunked transfer framing
is removed, and gzip/deflate content encoding is decoded when possible.
Unsupported content encodings are offered as clearly marked encoded bodies,
not original files. HTTPS, HTTP/2, HTTP/3, multipart range reconstruction and
206 Partial Content are not supported. Missing TCP bytes, incomplete HTTP
framing, or a missing FIN on close-delimited responses prevent recovery of the
affected object; earlier complete objects may still be returned.
The default total reassembled stream / export limit is 512 MiB, configurable
through MAX_HTTP_EXPORT_BYTES (bytes) in the container environment. Docker Compose also exposes MAX_PCAP_BYTES (default 1 GiB) and MAX_PACKETS as environment overrides. Export memory can exceed the recovered file size because reassembly and decoding keep intermediate buffers; concurrent large requests multiply that cost. Downloads
are untrusted, served as attachments, and never executed by PacketTrain.

## Arrange the analysis workspace

Use the **↑** control on any analysis panel or individual graph to move it directly below the capture and TCP stream selector. Use **↶** to restore that panel, or **Reset layout** to restore all panels. Promoted panels remain in place when you change streams and their order is remembered in your browser. The previous/next stream buttons make it easy to compare consecutive conversations; the selector stays visible while scrolling on desktop-sized screens.

## Reading the visualization

- Each dot crosses the capture line at its trace time. See Capture timing
  above for the handshake bounds and fallback behavior.
- **Auto** targets two seconds per one-way crossing using the RTT override
  when set, otherwise the stream estimate. At 20 ms RTT, the 10 ms flight
  takes two seconds at 1/6.67× on the teaching clock. Manual speed stays
  selected until you click Auto or load another stream.
- Data records are length-scaled rectangles. Their width represents modeled
  serialization time relative to estimated one-way transit, with limits to
  keep the view readable. `G` marks a captured payload over 1460 bytes that
  may represent GRO/LRO aggregation or jumbo traffic. It is one capture
  record, not a proven count of wire packets.
- Green is data; purple indicates PSH. SYN, SYN+ACK, FIN, and RST are labeled
  on their moving control dots. Red `R` marks a TShark retransmission
  indicator. Blue `D` is a duplicate ACK; `S` means the ACK contains a SACK
  block. A packet with SACK takes precedence over its duplicate ACK label.
- **X** is shown only for a sequence gap with duplicate ACK or SACK evidence.
  It means an inferred missing range, not a measured physical loss location.
- The link rate is a user-supplied model parameter, defaulting to 1 Gb/s. The
  app calculates serialization time for a typical captured data frame and
  bandwidth-delay product; it does not infer link speed from the PCAP. Set it to
  the actual link under test when the model matters. If the modeled first
  flight would take much longer to serialize than the observed frame timestamp
  span, the interface flags that mismatch. Capture timestamps can precede
  physical transmission.
- Advertised MSS, first data flight, and large capture-record counts come from
  the selected stream. Large records can be caused by jumbo MTU, GRO/LRO, or
  capture before segmentation. The app does not assert their on-wire count.
- RTT uses the long handshake leg when the capture point can be inferred; the
  median TShark ACK RTT sample is a fallback. Neither measures individual
  one-way delays. Override the result if you have a better measured RTT.
- The first 5,000 packet rows are listed. `MAX_PACKETS` bounds the selected
  connection, and the default capture-size limit is 256 MiB. Raise
  `MAX_PCAP_BYTES` explicitly when the cache volume has enough space.

The interface is intended for an isolated lab or a trusted reverse proxy.
It does not include user authentication. File selection is constrained to the
mounted directory and TShark runs without shell interpolation.

## Development

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt pytest
pytest -q
PCAP_DIR=./pcaps python app.py
```

`python3 -m pytest -q` is the most portable invocation when a system `pytest`
launcher does not place the repository root on `sys.path`.

The deterministic transport edge-case fixture can be rebuilt with
`python3 tests/fixtures/build_tcp_edge_cases.py`. It covers spurious and fast
retransmission, duplicate ACK/SACK recovery, out-of-order arrival, sequence
gaps, zero-window recovery, and independent window scaling. See
`docs/TECHNICAL-AUDIT-2026-12.md` and
`docs/ADVANCED-TCP-TROUBLESHOOTING.md` for the verification results and evidence
standards.
