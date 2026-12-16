BEGIN TRANSACTION;
CREATE TABLE decisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    tool_input_hash TEXT NOT NULL,
    data_sensitivity INTEGER NOT NULL,
    tool_privilege INTEGER NOT NULL,
    reversibility INTEGER NOT NULL,
    external_impact INTEGER NOT NULL,
    autonomy_context INTEGER NOT NULL,
    composite_score REAL NOT NULL,
    max_dimension INTEGER NOT NULL,
    band TEXT NOT NULL,
    rationale TEXT,
    source TEXT,
    outcome TEXT DEFAULT NULL,
    policy_version TEXT NOT NULL,
    session_id TEXT,
    routing_model TEXT,
    routing_floor TEXT,
    metadata TEXT,
    -- Floor attribution: WHICH policy floor raised this band, and to what.
    -- NULL on every action that matched no floor. Before these columns the only
    -- record was prose inside `rationale`, so "show me the rule that caught this,
    -- not the verdict" was a text-search question rather than a query.
    fired_rule_id TEXT,
    floor_band TEXT,
    -- WHO the action was taken on behalf of. `ActingIdentity` has always been
    -- captured on the Action and emitted to NDJSON events; it never reached this
    -- table, so an audit log could not answer "who authorised this" at all.
    acting_principal_id TEXT,
    acting_principal_type TEXT,
    -- WHICH policy content decided. `policy_version` is a string the author types;
    -- two deployments can both say "0.2.0" with different thresholds and floors, and
    -- a policy can change under a version that stays the same.
    config_hash TEXT,
    -- WHICH declared posture decided, when one was named. `policy_preset` holds the
    -- packaged preset name ("read_only"), which is the thing a control owner can
    -- defend in one sentence where a bag of thresholds cannot. NULL means no preset
    -- was named -- including a preset copied to a local path, which is no longer the
    -- preset whatever it started as.
    policy_preset TEXT,
    -- The FULL outcome sequence, append-only JSON. `outcome` holds the latest value
    -- and is overwritten by design; without this column a decision that went
    -- pending -> approved -> executed left no trace of having been anything else.
    outcome_history TEXT,
    -- Tamper-EVIDENCE seam. `record_hash` covers this row's decision fields plus the
    -- previous row's hash, so removing or editing a row breaks the chain from that
    -- point on. Evidence, not proof: the file is local and writable, so a writer who
    -- rewrites the whole tail can produce a consistent chain.
    prev_hash TEXT,
    record_hash TEXT
);
INSERT INTO "decisions" VALUES(1,'2026-11-29T09:19:39.287389+00:00','Read','0969f0f16c93dd32',0,0,0,0,0,0.0,0,'GREEN','GREEN '||char(8212)||' Read: normalized score 0.00, max_dim=0','adapter',NULL,'0.2.0',NULL,'M1','M0',NULL,NULL,NULL,NULL,NULL,'d196c008feb89a0f',NULL,NULL,NULL,'2da97a4c770bf0773873f01750ff70ee309332a17aac3746d0275d78bbd81560');
INSERT INTO "decisions" VALUES(2,'2026-11-29T09:19:39.291540+00:00','Bash','fe344b7018d3de05',0,4,4,1,0,10.8,4,'RED','RED '||char(8212)||' Bash: Tool Privilege=4 ('||char(8805)||' RED threshold 4); Reversibility=4 ('||char(8805)||' RED threshold 4)','adapter',NULL,'0.2.0','s-1','M4','M4','{"session_id": "s-1"}',NULL,NULL,NULL,NULL,'d196c008feb89a0f',NULL,NULL,'2da97a4c770bf0773873f01750ff70ee309332a17aac3746d0275d78bbd81560','fb088b2a9b7156b62cfa22199549d0d27259bbb6c2111890d78e6bea8eca8be0');
INSERT INTO "decisions" VALUES(3,'2026-11-29T09:19:39.294675+00:00','Write','',0,0,0,0,0,0.0,0,'RED','injection detected in tool input: [override] Matched: (?i)\b(?:ignore|disregard|overlook|bypass|skip)\s+...','adapter-input-block','blocked','unscored',NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,'d196c008feb89a0f',NULL,'["blocked"]','fb088b2a9b7156b62cfa22199549d0d27259bbb6c2111890d78e6bea8eca8be0','731108f428e900f63265b472c9c1bbe6ce17a0041eee86015156082b2eb69d2e');
INSERT INTO "decisions" VALUES(4,'2026-11-29T09:19:39.296355+00:00','Bash','00c4022c07c951cd',0,3,2,1,0,6.8,3,'ORANGE','ORANGE '||char(8212)||' Bash: Tool Privilege=3 ('||char(8805)||' ORANGE threshold 3)','adapter',NULL,'0.2.0',NULL,'M1','M0',NULL,NULL,NULL,NULL,NULL,'d196c008feb89a0f',NULL,NULL,'731108f428e900f63265b472c9c1bbe6ce17a0041eee86015156082b2eb69d2e','efcac3c4389fc0cb941cc7802f985764c2ff618a6a344e7ae5fb4e36803de846');
CREATE TABLE remembered_decisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tool_name TEXT NOT NULL,
    input_pattern TEXT NOT NULL,       -- normalized pattern (e.g. "docker compose *")
    decision TEXT NOT NULL,            -- approved | denied
    scope TEXT NOT NULL,               -- "global" | "project:<name>"
    band_override TEXT,                -- band to downgrade to (e.g. "GREEN")
    remembered_at TEXT NOT NULL,
    expires_at TEXT,                   -- NULL = permanent
    source_decision_id INTEGER,        -- FK to decisions.id that triggered this
    UNIQUE(tool_name, input_pattern, scope)
);
CREATE INDEX idx_decisions_band ON decisions(band);
CREATE INDEX idx_decisions_timestamp ON decisions(timestamp);
CREATE INDEX idx_decisions_tool_hash ON decisions(tool_name, tool_input_hash);
CREATE INDEX idx_remembered_scope ON remembered_decisions(scope);
CREATE INDEX idx_remembered_tool ON remembered_decisions(tool_name, input_pattern);
DELETE FROM "sqlite_sequence";
INSERT INTO "sqlite_sequence" VALUES('decisions',4);
COMMIT;
