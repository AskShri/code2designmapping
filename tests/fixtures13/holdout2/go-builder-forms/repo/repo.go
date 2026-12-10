package repo

import "example.com/sq1/pg"

type TaskRepo struct {
	*pg.Postgres
}

func (r *TaskRepo) Archived() error {
	q := r.Builder.Select("id")
	q = q.From("archived_tasks")
	s, a, err := q.ToSql()
	if err != nil {
		return err
	}
	_, err = r.Pool.Query(s, a...)
	return err
}
