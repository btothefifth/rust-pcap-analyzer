# What is still open

This is the list of known faults, limits and missing pieces, with what a person notices and what
would solve each one. [Is it ready for production?](READINESS.md) says what the program may be used
for today, and [Status](../STATUS.md) describes the parts that work.

Each entry was checked against the code or the documents, and many by running the program with small
made-up captures. An entry leaves this list when it is solved.

**Who can solve it:** *code* means a developer can do it now. *Owner* means somebody has to decide
first. *Outside* means it needs a real network, another computer or another person.

A few words used below:

- A **recorder** is the program that writes network traffic into capture files, one after the other.
- A **request** and its **reply** are a question to a device and the answer. The program pairs them.
  A pair is **certain** if the capture proves it, and only **possible** if another pairing
  would also fit.
- A **storage group** is one input of the workspace. The files of a recorder are put into groups.
- A **view** (snapshot) is the state of the workspace at one moment. Old views stay readable until
  they are removed.

## The most important ones

1. Nobody has used the program with a real recorder on a real network
   ([A1](#a-not-tried-or-not-decided)).
2. If the recorder listens on two network ports, one for each direction, no request is paired with its
   reply ([B1](#b-pairs-of-request-and-reply)).
3. A search can say "complete" although something was left out ([D1 to D4](#d-answers-that-can-mislead)).
   "Complete" means that every connection the program knows was decoded. It does not mean that the
   recording has nothing else. The README promises that gaps are reported, so these are faults and not
   only limits.
4. On connections that stay open for long, most pairs soon are only possible and not certain. A lost
   packet, a pause and the change to a new storage group each have this effect
   ([B2 to B5](#b-pairs-of-request-and-reply)).
5. A recording that never ends fills the workspace, and then a person has to make room
   ([C1](#c-recordings-that-go-on-for-days)).
6. Recording or importing can stand still and the page does not say so
   ([C2 and C3](#c-recordings-that-go-on-for-days)), and one damaged file can stop the whole workspace
   ([C4](#c-recordings-that-go-on-for-days)).

## A. Not tried or not decided

| | What is open | What it means | Next step | Who |
|---|---|---|---|---|
| A1 | **Never used with a real recorder on a real network.** | The decoders were compared with public captures. The whole chain of following, storing and searching has only seen made-up traffic. | Run the [check](READINESS.md#run-the-check) for a day next to a real recorder, on a copy of its files, or get some hours of approved traffic. | Outside |
| A2 | **Nobody has agreed what is good enough.** | All [questions to the owner](READINESS.md#what-the-owner-has-to-supply) are unanswered, so every time limit is a proposal. For the delay until decoded values can be searched there is not even a proposal. | Name the recorder, the length of its files, the busiest traffic and how long to keep data. These four decide most of the rest. | Owner |
| A3 | **Speed was measured on one fast computer only.** | Not measured: 8 processor cores, a slow or network disk, several recorders at real rates, and more than 30 minutes. All programs together used up to 3.7 GB of memory with four helpers. No guide says so, and there is no common limit. In a container the program does not see a limit on processor time. | Run the check on a computer with 8 cores and 16 GB of memory, and once for 24 hours with little data to keep. | Outside |
| A4 | **No independent security review.** | A capture can be made by an attacker. The programs that read it have limits on time, output and memory, but they run with all rights of the user. Open only captures from sources you trust. | Choose a reviewer. Until then, start the capture readers on Linux without network and with access only to the files they need. | Owner, code |
| A5 | **No comparison with Arkime and Zeek in daily use.** | Both were run once on small captures, and their published results were compared. Saved searches, summaries and logs that teams rely on were not. | Run fixed versions of both on two or three public captures and explain every difference. The owner names the searches that matter. | Code, owner |
| A6 | **DNP3 and IEC 104 values were not checked on traffic of real stations.** | The message headers agree with TShark on public captures. The values, their quality and their times [agree with TShark](../search/POINTS.md) on self-made captures only. IPv6, VLANs and tunnels have only a few fixed examples in the tests of pairs. | Compare the values on public captures next, then on approved traffic. Add IPv6 and VLANs to the random test of pairs. | Code, outside |
| A7 | **The newest pages were never opened in a real browser, and no user has tried the program.** | The search for DNP3 and IEC 104 points, the packet list and the parts of a long session were tested with simulated clicks. Faults in layout or keyboard use would not be seen. | Add them to the browser test. Then let two people do the [pilot](PILOT.md). | Code, owner |
| A8 | **Windows and macOS were not tried since the workspace was rebuilt.** | The guides give commands for Windows, but nobody knows if they work. The memory limit works on Linux only. | Decide if these systems are wanted. Then run the full check, one recorder and one crash on each. | Owner, outside |
| A9 | **The check of a recorder cannot give a clear yes for a real network.** | Made-up traffic comes with a list of what must be found. A real network has none, so the best result there is `not_qualified`. The check writes DNP3 traffic but does not compare its values, and it has no IEC 104 traffic. | Let TShark read a sample of the files as a second reader. Then add DNP3 values and IEC 104. | Code |
| A10 | **A full disk and a power cut were only imitated.** | The tests pretend that the disk is full, and they kill programs. After a real power cut an empty marker file may have to be deleted by hand, and the guide for that case does not name it. | Fill a small separate disk, and cut the power of a virtual computer during imports. | Code |
| A11 | **Rows in lists are not checked by the second program until somebody opens them.** | Lists, counts and alerts come from one program. A fault in it would be noticed when a row is opened, or in the sample that the check of a workspace takes. The page does not mark such rows. | Confirm or reject this in [ADR 0007](../adr/0007-long-recordings.md). A middle way is to check the rows behind each alert first. | Owner |
| A12 | **No person is named who has read the code.** | The code was written with an AI, and where a second reader is named, it was another session of the same AI. Two such sessions can overlook the same mistake. They found faults in nearly every large change, and the last corrections were often tested but not read again. | Let a person who knows network protocols read the parts that decide which pairs are certain and what gets deleted. | Owner |

## B. Pairs of request and reply

| | What is open | What it means | Next step | Who |
|---|---|---|---|---|
| B1 | **Two network ports, one for each direction, give no pairs.** | A tap is a small box that copies a line, and it often gives out the two directions on two plugs. The recorder then writes one file with two interfaces, and the program takes each for a line of its own. Each connection appears twice, no reply is paired, and a search for a register that was read finds nothing. The result says "incomplete" because of missing bytes, although no packet is missing. The same happens if only one direction carries a VLAN mark. | Let the description of a recorder say that two interfaces are the two halves of one line. Until then, say in the guide that both directions must arrive on one interface. | Code |
| B2 | **A connection that was open before the recording, or that lost a packet, does not become certain again.** | Control computers keep connections open for weeks, and recorders lose packets. All later pairs that depend on the order of the replies stay possible until the connection ends. The comparison with normal behavior raises no alert from them and lists the time as not covered. | Write a rule for when a connection counts as certain again, for example after enough exchanges that fit in only one way. Test it with the random test that knows the true pairs. | Code |
| B3 | **A pause of more than two minutes cuts a connection.** | A station that is asked every five minutes gets a session for each question, and only the first reply is certain. A reply after more than two minutes is not paired: the request is called unanswered, and the search says "complete". A packet lost just before the pause is not reported as lost. | Go on with the same connection if its running byte numbers go on without a gap. Until then, name the pause in the row and in the guide. | Code |
| B4 | **Many packets of other devices cut a quiet connection.** | After 100,000 packets without one of its own, a connection is taken as ended. This happens before the two minutes when more than about 830 packets are recorded each second. The guides do not say it. | Use the time only, and count packets only where a capture has no times. | Code |
| B5 | **Each new storage group cuts all open connections.** | A group ends after 1,024 files, or after 65,536 pairs of a connection and a file. With one file a minute that is 17 hours, and with 1,000 connections in each file about one hour. A connection that stays open is listed twice, and its later pairs are only possible. | Let a new group state that it follows the last one without a gap, and hand over the state of open connections. | Code |
| B6 | **A device that leaves one request unanswered makes later pairs uncertain.** | Some Modbus clients give every request the same number. After one missing reply the later ones are paired by order, and some stand beside the wrong register. They are marked, but the other possible request is not shown. | Show the other possible request. Use the usual reply time to notice a shift by one. | Code |
| B7 | **Between the parts of a long connection a few things get lost or appear twice.** | If a border lies between a request and a late reply, the reply can lack its register. A message that was sent again can be listed twice. If the packets of the two directions are far out of order, as in files joined from two recorders, a reply can be listed twice or not at all. The comparison of two capture points cannot read parts and skips long Modbus connections. | Hand the waiting request to the later part. Let the comparison read the same parts as the search. | Code |
| B8 | **Traffic that is seen twice, with and without a VLAN mark, is counted twice.** | Some switches copy a packet before and after they add the mark. Exact copies in the same network are recognized, these are not, and nothing points it out. | Notice two connections with the same addresses, ports and byte numbers at the same time, and show a note. | Code |
| B9 | **A device that connects again from the same port can lose all messages of the new connection.** | Each connection starts its byte numbers at some value. If the old connection was not closed properly and the new numbers are close to the old ones (within about 4 million), the program cannot tell the two apart and leaves the packets out. The search says "incomplete", but a poll or a write in the new connection is not found. Simple devices that connect again right after a reset can cause this. | If the start of the new connection was recorded and the other side confirmed its number, give all that follows to the new one. | Code |
| B10 | **An IEC 104 command is called unanswered if the station leaves out one address in its confirmation.** | A command can carry the number of the control center that sent it. The standard wants the station to repeat it. If a station writes 0 there, the search says "no reply" and "complete". Whether real stations do this is not known. | If only this number differs and only one command fits, show the pair as possible. | Code |
| B11 | **Some correct Modbus messages count as unresolved.** | For the functions 7, 8, 11, 12 and 17 (diagnosis and identity of a device), the request and the reply have a row each and are not joined. It looks as if a packet were missing. | Pair them by their number and function, without reading their content. | Code |
| B12 | **A device that breaks the rules can still cause a wrong certain pair.** | Two cases are known: a device that answers one Modbus request twice while the next request with the same number is open, and an IEC 104 sender that repeats a command although the other side confirmed it. Both were built by hand and not seen in real traffic. | Collect such cases from real traffic first. Then decide if these pairs become only possible. | Outside, code |

## C. Recordings that go on for days

| | What is open | What it means | Next step | Who |
|---|---|---|---|---|
| C1 | **Old recordings are not removed by a rule, and not on the page.** | Importing stops at the first of three limits. *Space:* 10 GiB unless set otherwise, which the example plant network uses up in one to two hours (calculated). *Files:* about 10,000 recorder files, a week with one file a minute. *Storage groups:* 64, which 20 new connections a second use up in about two and a half days. Then a person has to stop the desktop and use three commands. | Decide how much to keep. Add a rule by number of files, days and bytes, and one button on the page. Test it with groups that fill up by connections. | Owner, code |
| C2 | **If the recorder stops, the page still says "Up to date".** | That only means that no finished file waits. The page does not show when the last file came, and nobody gets a message. | Show the time of the last file, and a warning when none came for two or three times the usual length of a file. Say in the guide how the status file can raise an alarm. | Code |
| C3 | **An "Analyze" run takes all free space and may not give it back.** | While it runs, and after it until somebody asks for its state, imports and searches are refused with "free space or raise the budget", although the disk is nearly empty. | Give back the space when the run ends, and reserve only a fixed share. | Code |
| C4 | **One damaged index file stops everything.** | The session list, the transaction search, refresh and all recorders stop for every capture, and the page does not say which capture it is. The way out is to stop the server and remove that input on the command line. A damaged file of decoded results has to be deleted by hand, although it can be made again. | Leave a damaged capture out with a clear note and go on. Make damaged results again without help. | Code |
| C5 | **The messages about these limits mislead.** | With too many files the message and the guide say to allow more disk space, which does not help. With too many groups the recorder stops with `input_limit`, and the table in its guide does not list this reason. | Give each limit its own message with the number in it, and show how much of each is used. Then store fewer files for each recorder file. | Code |
| C6 | **After 4,096 removed views no further view can be removed.** | The names of removed views are kept for ever, and the list has a limit. Then old space cannot be freed any more. | Remember only the newest names. | Code |
| C7 | **Decoded messages take much room, and only 1 GiB of them is kept.** | About 800,000 requests of one register fit, or 56,000 of 125 registers. At 500 requests a second that is 27 minutes or two minutes. A search further back decodes the traffic again. With all evidence, a workspace was up to 129 times as large as its captures. | Build the compact rows of [ADR 0007](../adr/0007-long-recordings.md). As a first step, make the size a setting. | Code |
| C8 | **With default settings, 1,000 requests a second are decoded too slowly.** | In one run with four helpers the rest took 22 seconds after the traffic ended. The check allows 15, which nobody has agreed to. With twelve helpers it took 8. The last part of each open connection is decoded again after every file. | Save the state of the decoder at the end of each file. Decide if checksums may be made faster, with a small exception to the ban on `unsafe` code or with an outside library. | Code, owner |
| C9 | **Work grows with the number of files.** | With 3,000 small files, one more file takes 2.4 seconds. The first session list after a new file reads all sessions, and each page of search results runs the search again. | Add only the new sessions to the list in memory, and keep a sorted result for its next pages. | Code |
| C10 | **A restarted recorder can be ignored without a warning.** | If its new files have lower numbers than the first imported one, they count as too late. The page names them, but the state still says "Up to date". | Show a warning state. Offer to start a new group by the time in the file name. | Code |
| C11 | **One missing or refused file holds back all later ones, unless a setting was made.** | The page says that it waits, but not that `missing_after` lets it go on with a marked gap. | Decide on a default, or name the setting in the message. | Owner, code |

## D. Answers that can mislead

| | What is open | What it means | Next step | Who |
|---|---|---|---|---|
| D1 | **Packets that belong to no connection are left out, and the search says "complete".** | The program cannot give some packets to a connection: those after a reset signal although the talk goes on, those of a connection that uses the same ports again and whose start was not recorded, and those that the recorder cut short. In a test 20 of 25 polls were missing without a word. | Let every search count these packets for the chosen device and time, and say "incomplete" with the reason. Later, read what was kept of a cut packet. | Code |
| D2 | **Modbus and DNP3 over UDP are not searched, and the search says "complete".** | Some stations use UDP, a simpler way to send packets than TCP. The page only says that no TCP session was found. | Count these sessions as not searched, with a reason. Then decide if they shall be decoded. | Code |
| D3 | **A search for a time without a recording says "complete".** | Somebody searches the last ten minutes while the import is behind, or a day before the recording began. Nothing says that there is no recording of that time. | Compare the chosen period with the times of the imported files, and name the part without a recording. | Code |
| D4 | **A reply after more than two minutes counts as no reply.** | See B3. The search says "complete". | As B3. | Code |
| D5 | **One missing file makes every search in its group "incomplete".** | A group can hold 17 hours, and the warning also stands at times that it does not concern, so people stop reading it. After the first group the page also names the wrong file, because it counts inside the group. | Report a missing file only if it lies in or next to the chosen time, or if a connection found goes across it. Show the number that the recorder gave it. | Code |
| D6 | **The timeline leaves out DNP3 connections without saying so.** | It shows Modbus values only, and its list of left-out connections is empty. | Add the connections of other protocols to that list. | Code |
| D7 | **After a damaged header or an unlucky loss, intact DNP3 and IEC 104 messages are hidden.** | Nothing more is read from that side of the connection until the next lost packet. In a test one wrong byte hid 34 intact answers. The search says "incomplete", but not that intact values are missing. For IEC 104 the same happens after a lost packet if the next one starts inside a message, and after a repeated single byte at the start of the recording: all later messages of that side are missing until the next loss. Two damaged IEC 104 messages close together can rarely lead to a false "no reply". | Look for the next valid start with a correct checksum, and mark what follows. | Code |
| D8 | **A wrong port setting can swap client and device.** | The program then names the client as the device without a warning. On a port that nobody named, a device shows no registers. | Warn if the messages contradict the chosen side. Suggest a port if the traffic looks like Modbus. | Code |
| D9 | **Two small faults in the decoders.** | If exactly the last byte of a connection and its closing packet are both missing, no loss is reported. `pcap-depth` calls a normal DNP3 request an incomplete file transfer if its list of objects is very short. The search in the workspace is not affected by the second. | Name the first case. Look at the kind of object before reading a file name. | Code |
| D10 | **Some guides contradict the program.** | One page promises about 64,000 files in a workspace, and the real limit is about 10,000. The security page names one way to capture live, and there are two. The page of limitations describes an older program. One page says that Arkime and Zeek were never run, another shows their results. The readiness page shows speeds from an older version. | Correct these sentences in one change, with the new measurements. | Code |
| D11 | **A damaged packet can give a certain pair with a wrong value.** | TCP packets carry a checksum, a number that shows damage on the way. The search does not use it, because many computers record their own packets before the number is filled in. If the recorder has only the damaged copy, its value counts as real. This is very rare. | Notice a wrong checksum if other packets of the same sender have a right one, and mark the pair as only possible. | Code |
| D12 | **A packet that the recorder cut short is not compared with its repeat.** | If the two copies say different things, the program sees only the whole one and calls the pair certain. | Read what was kept of a cut packet, and mark the place if it disagrees. | Code |
| D13 | **A missing file can still leave a wrong "no request".** | If a connection sends nothing in the first file after the missing one, a later reply is not linked to the gap. | Keep the mark for the gap until the connection is seen again. | Code |
| D14 | **A repeated first packet can hide messages.** | Some recordings show the opening of a connection again much later. If the connection was cut before, or its real opening was not recorded, the messages after the repeat are missing. | Compare the repeat with the byte numbers of the connection as it was before the cut. | Code |
| D15 | **The comparison with normal behavior does not tell all networks apart.** | Two tunnels, or two network ports of one recorder, can use the same addresses for different devices. A packet that could not be read then makes the time of both devices count as not covered. | Keep the tunnel and the port as part of the address. | Code |
| D16 | **A search can say "incomplete" although nothing is missing.** | If a client connects, waits, and sends a sign of life of one byte before its first question, that packet counts as one without a connection. All pairs are still found. | Accept one byte just before the first one of a connection, as it is accepted later. | Code |

## E. Limits while searching

| | What is open | What it means | Next step | Who |
|---|---|---|---|---|
| E1 | **A long transaction search stops at fixed limits and cannot be continued.** | One search looks at 4,096 connections or parts at most, and which ones does not follow the time. It keeps 16,384 rows. It says that it is incomplete. Above 65,536 matching connections it is refused. Captures imported by hand are decoded on a click, 64 connections each time. | Take the newest connections first, and give a stopped search a place to go on from. Decode such captures in the background. | Code |
| E2 | **One large task at a time.** | Searches, opened evidence and imports of several people take turns. After 15 seconds of waiting the answer is `workspace_busy`. A cancel stops the work of others too. | Let tasks that only read run side by side on a fixed view. Let a cancel name its task. | Code |
| E3 | **A timeline fails as a whole if one connection cannot be decoded.** | It also stops after 64 parts, 60 seconds or 128 MiB. That is about one hour of ten polls a second with one register, and five minutes with 125. | Mark the time of the failed connection as unknown and show the rest. Then build the timeline from the stored rows. | Code |
| E4 | **The view of lost packets is refused above 4,096 connections or 1 GiB.** | A recorder passes that soon, because all files of a group count together. | Let the view take a period or a device. | Code |
| E5 | **Many errors on the page are internal codes.** | A person reads `import_bytes / source / reduce_input` for a capture that is too large. The server often sends the limit or the file name, and the page drops them. While it decodes DNP3 or IEC 104, the page says "decoding Modbus". | Keep these details, and write a sentence for the ten errors that people meet first. | Code |
| E6 | **After an update, older views no longer open, and the message sounds like lost data.** | The page shows `restore_dependency`. The cure is to refresh and search again. Saved cases are not affected. | Use an own message with a refresh button. | Code |
| E7 | **Captures without times give no rows.** | This is rare. The search says "incomplete" with the reason `replay_failed`. | Name the real reason. | Code |
| E8 | **Some content is not read.** | Encrypted industrial traffic shows only as an encrypted connection. Compressed capture files have to be unpacked first. The serial form of Modbus (RTU) inside a network connection, as simple converters send it, gives no registers and only a general reason. DNP3 pattern commands show as a command, but not which outputs they switch. Of a message with more than about 1,000 values only the first ones have rows. | Decode the pattern commands first, and name the serial form as the reason. Ask the owner if files are compressed or traffic is encrypted. | Code, owner |
| E9 | **Some lists show only their first entries.** | The list of saved "Analyze" runs shows 100 in random order, and after 128 runs no new one starts until folders are deleted by hand. The list of packets without a session shows 100. | Sort the runs by time and add a delete button. Add "next" to the packet list. | Code |
| E10 | **Fixed sizes.** | A capture file may have 1 GiB, and an import 65,536 connections. A list of all sessions of a period and a device map stop at 65,536 too. `pcap-evidence analyze` fails above a report of 512 MiB, in a test at 9 MiB of capture. | Show the limit and the actual size in each message. Offer to split a large file. | Code |
| E11 | **Point searches in captures with times before 1970 are slow.** | The results are right, but a slower way is used. This only concerns recorders with a clock that was never set. | None planned. | Code |

## F. Not built

| | What is open | What it means | Next step | Who |
|---|---|---|---|---|
| F1 | **More industrial protocols in the workspace.** | Messages of Modbus, DNP3 and IEC 104 can be searched. The project has decoders for S7, EtherNet/IP, PROFINET, OPC UA, BACnet and GOOSE, but only for one file at a time with a separate program. | Ask the first users which protocols their devices speak. | Owner |
| F2 | **Timeline, comparison with normal behavior and written answers for DNP3 and IEC 104.** | These protocols can be searched, and their evidence can be opened. History of a value, alerts, exported messages and the comparison of two capture points by message are for Modbus only. | Ask the first users what they need. The export and the device map can come first, because the rows exist. | Owner, code |
| F3 | **More than one exchange in a case, and saving packets from the page.** | A case is the file with evidence that one person gives to another. On the page it holds one request with its reply. The command line takes up to 32. A web session can be looked at packet by packet, but not saved from the page. | Add "save these packets as a capture file". Then let a case take several items. | Code |
| F4 | **A signature and a lasting format for cases.** | Nothing in a case shows who made it. It also tells its receiver the time and position of every packet of the capture. The format changed without a new version number, so an older program calls a new case damaged. | Decide if cases leave the organization, and from when they must stay readable. | Owner |
| F5 | **Search for names, and counts over time.** | DNS names, web addresses and names of certificates cannot be searched in the workspace. An "Analyze" run of one capture can filter some of them. "Writes to each device in each hour" cannot be asked in one request. | Add DNS names with time and addresses first. Then add counts for each device, operation and hour. | Code |
| F6 | **A released version.** | There is no installer, no version tag and no tested update. The programs do not agree on their version number. A backup is a full new copy, and the program has to stop for it. | Choose a version number and make one Linux archive with checksums. Test installing, updating and going back on a clean computer. | Owner, code |
| F7 | **A server for several people, and capture without a separate recorder.** | The page opens only on the computer on which the program runs, there is one key for everybody, and nothing records who looked at what. Both extensions are prototypes. The [server](SHARED.md) has no sign-in and takes 16 MiB for each file. The [live capture](LIVE_CAPTURE.md) works for one source and a limited time. | Decide how many people will use it and from where. For a trial, describe and test one safe way to open the page from another desk. | Owner |
| F8 | **Faster tests.** | The Python tests take about 20 of the 30 minutes that they may take, and longer on GitHub, where they are stopped. Some depend on the speed of the computer. | Run the test files side by side, and wait for events instead of fixed times. | Code |

## In which order

Without an owner, a developer can go on in this order:

1. The word "complete" (D1, D2, D3, D6) and the small faults that block people: C2, C3, C5, C6, E5.
   The guides at the same time (D10).
2. Two network ports for one line (B1).
3. One damaged file must not stop everything (C4).
4. Continuity: go on with a connection after a pause and across storage groups, and make it certain
   again after a loss (B3, B5, B2). These belong together, and D4 and D13 are solved with them. The
   reconnection from the same port (B9) and the hidden messages (D7) come next.
5. Compact rows and the saved state of the decoder (C7, C8), which also help E1 and E3.
6. Longer runs and a smaller computer (A3), and the comparison with other tools (A5, A6).

The owner of a network can help most with the four answers in A2, with one sentence on how the
traffic is copied for the recorder (B1), and with a few hours of approved traffic (A1).
