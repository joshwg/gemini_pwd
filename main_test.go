// Copyright (C) 2025 Joshua Goldstein

// main_test.go
package main

import (
	"database/sql"
	templatePkg "gemini-pwd/pkg/template"
	"log"
	"os"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

// TestMain is the entry point for testing. It sets up an in-memory SQLite database
// and runs the tests.
func TestMain(m *testing.M) {
	// Use an in-memory SQLite database for testing
	var err error
	db, err = sql.Open("sqlite3", ":memory:")
	if err != nil {
		log.Fatalf("Failed to open in-memory database: %v", err)
	}
	defer db.Close()

	// Create the database schema
	if err := createSchema(); err != nil {
		log.Fatalf("Failed to create database schema: %v", err)
	}

	// Initialize template renderer for tests
	templatePkg.InitRenderer("templates", "base.html")

	// Run the tests
	exitCode := m.Run()

	// Exit with the test result
	os.Exit(exitCode)
}

// TestDatabaseInitialization is a basic test to ensure the db is set up.
func TestDatabaseInitialization(t *testing.T) {
	if db == nil {
		t.Fatal("database is nil, TestMain setup failed")
	}
	// Ping to ensure the connection is alive
	if err := db.Ping(); err != nil {
		t.Fatalf("failed to ping database: %v", err)
	}
}

func TestDBFilePathFromEnv(t *testing.T) {
	cases := []struct {
		name    string
		value   string
		wantErr bool
	}{
		{"unset", "", true},
		{"relative", "../data/passwords.db", true},
		{"bare filename", "passwords.db", true},
		{"absolute", "/opt/data/passwords.db", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(dbFileEnvVar, tc.value)
			path, err := dbFilePathFromEnv()
			if tc.wantErr && err == nil {
				t.Errorf("expected error for %q, got path %q", tc.value, path)
			}
			if !tc.wantErr && (err != nil || path != tc.value) {
				t.Errorf("expected %q, got %q (err %v)", tc.value, path, err)
			}
		})
	}
}

func TestSessionTimeoutFromEnv(t *testing.T) {
	tests := []struct {
		value   string
		want    time.Duration
		wantErr bool
	}{
		{"", defaultSessionTimeout, false},
		{"2h", 2 * time.Hour, false},
		{"90m", 90 * time.Minute, false},
		{"10m", 10 * time.Minute, false},
		{"5m", 0, true},
		{"abc", 0, true},
		{"120", 0, true}, // bare number: unit is required
	}
	for _, tt := range tests {
		t.Run(tt.value, func(t *testing.T) {
			t.Setenv(sessionTimeoutEnvVar, tt.value)
			got, err := sessionTimeoutFromEnv()
			if (err != nil) != tt.wantErr {
				t.Fatalf("sessionTimeoutFromEnv(%q) err = %v, wantErr %v", tt.value, err, tt.wantErr)
			}
			if !tt.wantErr && got != tt.want {
				t.Errorf("sessionTimeoutFromEnv(%q) = %s, want %s", tt.value, got, tt.want)
			}
		})
	}
}
