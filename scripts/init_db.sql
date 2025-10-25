-- Initialize POC Generator Database
-- This script runs on first database creation

-- Enable pgvector extension
CREATE EXTENSION IF NOT EXISTS vector;

-- Create initial schema
CREATE SCHEMA IF NOT EXISTS poc_generator;

-- Set default search path
ALTER DATABASE poc_generator SET search_path TO poc_generator, public;

-- Grant permissions
GRANT ALL PRIVILEGES ON SCHEMA poc_generator TO pocgen;
GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA poc_generator TO pocgen;
GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA poc_generator TO pocgen;

-- Create audit logging function
CREATE OR REPLACE FUNCTION poc_generator.update_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = CURRENT_TIMESTAMP;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- Success message
DO $$
BEGIN
    RAISE NOTICE 'POC Generator database initialized successfully';
END $$;
