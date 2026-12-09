// Copyright (C) 2025 Joshua Goldstein

// constants.js - User-configurable application constants (JavaScript)

// Tag constants
const DEFAULT_TAG_COLOR = '#6B7280'; // dark gray - matches backend defaultTagColor

// Fetch timeout
const FETCH_TIMEOUT_MS = 30000; // Default HTTP request timeout (30 seconds)

// Idle session timeout
// SESSION_IDLE_MS comes from /session-config.js (server's PWD_SESSION_TIMEOUT, default 2h)
const IDLE_WARNING_SECONDS = 5 * 60; // Warning countdown before logout (5 minutes)

// Recent passwords browsing page
const RECENT_PASSWORDS_PAGE_SIZE = 10; // Number of entries shown per page
