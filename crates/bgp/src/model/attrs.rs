//! Decoded path attributes.
use crate::model::prefix::Prefix;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AsPathSegment {
    pub kind: u8,
    pub values: Vec<u32>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PathAttributes {
    pub origin: Option<u8>,
    pub as_path: Vec<AsPathSegment>,
    pub next_hop: Option<String>,
    pub med: Option<u32>,
    pub local_preference: Option<u32>,
    pub aggregator: Option<String>,
    pub communities: Vec<u32>,
    pub originator_id: Option<String>,
    pub cluster_list: Vec<String>,
    pub mp_reach: Vec<Prefix>,
    pub mp_unreach: Vec<Prefix>,
}
