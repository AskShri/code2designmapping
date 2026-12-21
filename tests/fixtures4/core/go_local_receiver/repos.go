package main

import "database/sql"

type Accounts struct{ db *sql.DB }

func (s *Accounts) Load() { s.db.Query("SELECT id FROM accounts") }

type Billing struct{ db *sql.DB }

func (s *Billing) Load() { s.db.Query("SELECT id FROM billing") }

type Cards struct{ db *sql.DB }

func (s *Cards) Load() { s.db.Query("SELECT id FROM cards") }

type Tags struct{ db *sql.DB }

func (s *Tags) Load() { s.db.Query("SELECT name FROM tags") }
