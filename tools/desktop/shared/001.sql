CREATE SCHEMA investigation;

CREATE DOMAIN investigation.identity AS text COLLATE "C"
    CHECK (VALUE ~ '^[a-f0-9]{64}$');

CREATE TABLE investigation.schema_revision (
    version integer PRIMARY KEY CHECK (version > 0),
    sha256 investigation.identity NOT NULL
);
CREATE TABLE investigation.accounts (
    actor investigation.identity PRIMARY KEY,
    display_name text NOT NULL CHECK (length(display_name) BETWEEN 1 AND 128)
);
CREATE TABLE investigation.workspaces (
    workspace investigation.identity PRIMARY KEY,
    owner_id investigation.identity NOT NULL REFERENCES investigation.accounts,
    revision bigint NOT NULL DEFAULT 0 CHECK (revision >= 0),
    source_revision bigint NOT NULL DEFAULT 0 CHECK (source_revision >= 0),
    source_digest investigation.identity,
    source_inventory text CHECK (octet_length(source_inventory) BETWEEN 1 AND 16777216),
    CHECK ((source_revision = 0 AND source_digest IS NULL AND source_inventory IS NULL)
        OR (source_revision > 0 AND source_digest IS NOT NULL AND source_inventory IS NOT NULL))
);
CREATE TABLE investigation.memberships (
    workspace investigation.identity REFERENCES investigation.workspaces,
    actor investigation.identity REFERENCES investigation.accounts,
    permission text NOT NULL CHECK (permission IN ('reader','editor')),
    PRIMARY KEY (workspace, actor)
);
CREATE TABLE investigation.records (
    workspace investigation.identity REFERENCES investigation.workspaces,
    kind text NOT NULL CHECK (kind IN ('case','annotation')),
    record_id investigation.identity NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    request_id investigation.identity NOT NULL,
    author investigation.identity NOT NULL REFERENCES investigation.accounts,
    body text NOT NULL CHECK (octet_length(body) BETWEEN 2 AND 65536),
    PRIMARY KEY (workspace, kind, record_id, revision),
    UNIQUE (workspace, request_id)
);

-- An immutable work identity includes native inventory, producer, parent,
-- schema and layout. Checkpoints survive disconnects. Only publications
-- grant normal readers access to a sealed generation.
CREATE TABLE investigation.builds (
    workspace investigation.identity REFERENCES investigation.workspaces,
    generation investigation.identity NOT NULL,
    parent bigint NOT NULL CHECK (parent >= 0),
    source_revision bigint NOT NULL CHECK (source_revision > 0),
    source_digest investigation.identity NOT NULL,
    provider text NOT NULL CHECK (provider IN ('filesystem','s3')),
    planned_bytes bigint NOT NULL CHECK (planned_bytes BETWEEN 1 AND 268435456),
    inventory text NOT NULL CHECK (octet_length(inventory) BETWEEN 1 AND 16777216),
    seal investigation.identity,
    abandoned boolean NOT NULL DEFAULT false,
    retry_of investigation.identity,
    PRIMARY KEY(workspace, generation),
    FOREIGN KEY(workspace, retry_of) REFERENCES investigation.builds,
    UNIQUE(workspace, retry_of)
);
CREATE TABLE investigation.checkpoints (
    workspace investigation.identity,
    generation investigation.identity,
    ordinal integer NOT NULL CHECK (ordinal BETWEEN 0 AND 4095),
    locator text NOT NULL CHECK (octet_length(locator) BETWEEN 1 AND 8192),
    PRIMARY KEY(workspace, generation, ordinal),
    FOREIGN KEY(workspace, generation) REFERENCES investigation.builds
);
CREATE TABLE investigation.publications (
    workspace investigation.identity,
    revision bigint NOT NULL CHECK (revision > 0),
    generation investigation.identity NOT NULL,
    previous bigint,
    published_at timestamptz NOT NULL DEFAULT current_timestamp,
    PRIMARY KEY (workspace, revision),
    FOREIGN KEY(workspace, generation) REFERENCES investigation.builds,
    FOREIGN KEY(workspace, previous) REFERENCES investigation.publications,
    CHECK ((revision = 1 AND previous IS NULL) OR (revision > 1 AND previous IS NOT NULL AND previous = revision - 1))
);
