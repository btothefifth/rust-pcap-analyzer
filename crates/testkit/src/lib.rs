//! Shared builders and typed assertions for this workspace's tests.
//!
//! This crate is a dev-dependency only. It has no dependencies and uses no production
//! encoder or decoder, so bytes built here are an independent witness for the code under
//! test. Every helper is safe to call from tests that run in parallel in one process.
//!
//! | Module | Contents |
//! |---|---|
//! | [`capture`] | classic pcap and pcapng file builders |
//! | [`packet`] | Ethernet, VLAN, IPv4, IPv6, TCP and UDP builders, Internet checksum |
//! | [`tiny_capture`] | one fixed TCP flow, fragments and tunnels built from [`packet`] |
//! | [`bgp`] | BGP-4 messages and the MRT and BMP containers that carry them |
//! | [`dnp3`], [`modbus`] | link-frame and ADU builders with an independent CRC |
//! | [`json`] | strict JSON parser, path accessor and assertion helpers |
//! | [`mod@scratch`] | unique temporary directories removed on drop |
//! | [`mod@sha256`] | SHA-256 written independently of the production one |
//! | [`talk`] | a random TCP connection, and a capture of it with losses and disorder |
//! | [`stations`] | random DNP3 and IEC 104 connections, and the truth about them |
//! | [`cli`] | run a binary and capture exit code, stdout and stderr |
//! | [`hex`] | hexadecimal text to bytes and back |

pub mod bgp;
pub mod capture;
pub mod cli;
pub mod dnp3;
pub mod hex;
pub mod json;
pub mod modbus;
pub mod packet;
pub mod scratch;
pub mod sha256;
pub mod stations;
pub mod talk;
pub mod tiny_capture;
