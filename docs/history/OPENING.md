# Opening evidence

`pcap-history opening SOURCE NEW_WORKSPACE` builds a fresh strict history in
a new workspace and prints a `pcap-evidence.history-opening.v1` summary. The
source limit is 16 MiB, the logical disk limit is 32 MiB, and the journal
limit is 65,536 records. The workspace holds capture-derived evidence.
The investigator uses a temporary directory and removes it after each call.

The command reads every TCP decision in journal order, including control-only
segments that have no payload range. `first_tcp` gives the frame, sender and
observed SYN decision of the first TCP record, or null without a TCP record.
`one_selected_generation` requires at least one TCP record and exactly one
selected placement per record, with a common generation. A simultaneous open
candidate in any decision sets `simultaneous_open_candidate`.

For a direction claim the investigator additionally requires a verified
single-session replay whose source digest matches, one TCP record per
contributing packet, frame one to be the first observed sender's opening SYN,
and no midstream, late SYN or simultaneous open. This says nothing about
traffic before capture, endpoint intent or client/server roles.
