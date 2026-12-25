CREATE EXTENSION IF NOT EXISTS vector;
CREATE TABLE IF NOT EXISTS audit_events (
 id BIGSERIAL PRIMARY KEY,
 event_uuid UUID NOT NULL UNIQUE,
 event_type TEXT NOT NULL,
 occurred_at TIMESTAMPTZ,
 ingested_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 source_dataset TEXT,
 synthetic BOOLEAN NOT NULL DEFAULT false,
 raw_record JSONB NOT NULL,
 ground_truth JSONB NOT NULL DEFAULT '{}'::jsonb,
 record_sha256 TEXT NOT NULL,
 actor TEXT NOT NULL DEFAULT 'system'
);
CREATE INDEX IF NOT EXISTS idx_audit_type_time ON audit_events(event_type, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_raw_gin ON audit_events USING GIN(raw_record);
CREATE TABLE IF NOT EXISTS cases (
 id BIGSERIAL PRIMARY KEY,
 case_uuid UUID NOT NULL UNIQUE,
 title TEXT NOT NULL,
 description TEXT NOT NULL,
 severity TEXT NOT NULL DEFAULT 'unknown',
 status TEXT NOT NULL DEFAULT 'open',
 verdict TEXT,
 verdict_reason TEXT,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 synthetic BOOLEAN NOT NULL DEFAULT false
);
CREATE INDEX IF NOT EXISTS idx_cases_created ON cases(created_at DESC);
CREATE TABLE IF NOT EXISTS entities (
 id BIGSERIAL PRIMARY KEY,
 entity_uuid UUID NOT NULL UNIQUE,
 entity_type TEXT NOT NULL,
 canonical_value TEXT NOT NULL,
 first_seen TIMESTAMPTZ,
 last_seen TIMESTAMPTZ,
 observation_count BIGINT NOT NULL DEFAULT 0,
 synthetic BOOLEAN NOT NULL DEFAULT false,
 UNIQUE(entity_type, canonical_value)
);
CREATE INDEX IF NOT EXISTS idx_entities_type_value ON entities(entity_type, canonical_value);
CREATE TABLE IF NOT EXISTS relationships (
 id BIGSERIAL PRIMARY KEY,
 relationship_uuid UUID NOT NULL UNIQUE,
 source_entity_uuid UUID NOT NULL,
 target_entity_uuid UUID NOT NULL,
 relationship_type TEXT NOT NULL,
 first_seen TIMESTAMPTZ,
 last_seen TIMESTAMPTZ,
 observation_count BIGINT NOT NULL DEFAULT 1,
 confidence DOUBLE PRECISION NOT NULL DEFAULT 1.0,
 origin TEXT NOT NULL,
 evidence_event_uuid UUID,
 synthetic BOOLEAN NOT NULL DEFAULT false,
 UNIQUE(source_entity_uuid,target_entity_uuid,relationship_type,evidence_event_uuid)
);
CREATE TABLE IF NOT EXISTS evidence (
 id BIGSERIAL PRIMARY KEY,
 evidence_uuid UUID NOT NULL UNIQUE,
 case_uuid UUID NOT NULL,
 audit_event_uuid UUID,
 evidence_type TEXT NOT NULL,
 description TEXT NOT NULL,
 source_reference TEXT,
 integrity_sha256 TEXT,
 synthetic BOOLEAN NOT NULL DEFAULT false,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS memories (
 id BIGSERIAL PRIMARY KEY,
 memory_uuid UUID NOT NULL UNIQUE,
 case_uuid UUID,
 memory_type TEXT NOT NULL,
 content TEXT NOT NULL,
 embedding vector(384),
 verification_status TEXT NOT NULL DEFAULT 'unverified',
 confidence DOUBLE PRECISION NOT NULL DEFAULT 0.0,
 valid_from TIMESTAMPTZ NOT NULL DEFAULT now(),
 valid_until TIMESTAMPTZ,
 version INTEGER NOT NULL DEFAULT 1,
 source_references JSONB NOT NULL DEFAULT '[]'::jsonb,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_memories_embedding ON memories USING hnsw (embedding vector_cosine_ops);
CREATE TABLE IF NOT EXISTS analyst_verdicts (
 id BIGSERIAL PRIMARY KEY,
 verdict_uuid UUID NOT NULL UNIQUE,
 case_uuid UUID NOT NULL,
 analyst TEXT NOT NULL,
 verdict TEXT NOT NULL,
 reason TEXT NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
