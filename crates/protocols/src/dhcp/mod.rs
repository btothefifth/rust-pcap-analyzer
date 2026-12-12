//! DHCP observations from one complete UDP datagram. Wire locations are
//! half-open and relative to the start of the outer message, including relays.
mod v4;
mod v6;

use crate::{framing::over_bound, Result};
pub use v4::{decode as decode_v4, header as v4_header, probe as probe_v4, Message as V4};
pub use v6::{candidate as v6_candidate, decode as decode_v6, probe as probe_v6, Message as V6};

const MAX_OPTIONS: usize = 256;

fn charge(remaining: &mut usize) -> Result<()> {
    *remaining = remaining
        .checked_sub(1)
        .ok_or_else(|| over_bound("dhcp_options", MAX_OPTIONS))?;
    Ok(())
}
