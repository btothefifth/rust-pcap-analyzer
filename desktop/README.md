# PCAP Evidence desktop

Build with Rust and run with Python 3.11 or later from the repository root.
The server opens a local workspace in your own browser. The browser client
ships as static ES modules and CSS and needs no Node installation.

```sh
cargo build --release --locked --workspace --bins
python3 -EBS -m tools.desktop.server --capture-root fixtures/semantics --workspace out/desktop-demo --engine target/release/pcap-product
```

On Windows, use `py -3.11` or a newer interpreter and append `.exe` to the
engine path. Open the full printed URL in a modern desktop browser. Keep
the URL private. Press Ctrl+C in the terminal to stop the server.

Select **Analyze** beside `modbus_fc23_split.pcap` and apply
`modbus port:502`. Select the read address under packet details. The hex
pane highlights the high byte in frame 4 and the low byte in frame 5.
Use **Follow session** for the whole exchange or **Events** for the
observations linked to that frame.

See the [inspection guide](../docs/product/GUI.md) for filters, trust
boundaries and testing, and [staging instructions](../docs/product/DEPLOYMENT.md#stage-a-movable-desktop)
for a relocatable directory on the same platform.
