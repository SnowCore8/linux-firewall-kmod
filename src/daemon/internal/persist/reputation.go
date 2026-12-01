package persist

import (
	"database/sql"
	"fmt"
	"time"
)

// IPReputation 是 IP 的信誉评分：基础分、风险向量、衰减状态、最后更新时间。
type IPReputation struct {
	IP          string `json:"ip"`
	Score       int    `json:"score"`
	LastUpdated int64  `json:"last_updated"`
	LastFailure *int64 `json:"last_failure,omitempty"`
	LastBan     *int64 `json:"last_ban,omitempty"`
	// TotalFailures / TotalBans 是**本列开始记录以来**的累计次数（列是后加的，
	// 迁移只补列不补史，老地址从 0 起算）。它们回答「这个地址累计闹过多少次」，
	// 与 score（当前信誉）和 last_*（最近一次）是三个不同的问题。
	TotalFailures int `json:"total_failures"`
	TotalBans     int `json:"total_bans"`
}

// reputationColumns 与 scanReputation 成对：三条读路径共用同一列序。
const reputationColumns = "ip, score, last_updated, last_failure, last_ban, total_failures, total_bans"

func scanReputation(rows interface{ Scan(dest ...any) error }) (IPReputation, error) {
	var (
		rep                  IPReputation
		lastFailure, lastBan sql.NullInt64
	)
	if err := rows.Scan(&rep.IP, &rep.Score, &rep.LastUpdated, &lastFailure, &lastBan, &rep.TotalFailures, &rep.TotalBans); err != nil {
		return IPReputation{}, err
	}
	if lastFailure.Valid {
		rep.LastFailure = &lastFailure.Int64
	}
	if lastBan.Valid {
		rep.LastBan = &lastBan.Int64
	}
	return rep, nil
}

func (db *DB) GetIPReputation(ip string) (*IPReputation, error) {
	var (
		rep                  IPReputation
		lastFailure, lastBan sql.NullInt64
	)
	ctx, cancel := db.queryCtx()
	defer cancel()
	err := db.reader().QueryRowContext(ctx,
		`SELECT `+reputationColumns+`
		 FROM ip_reputation
		 WHERE ip = ?`,
		ip,
	).Scan(&rep.IP, &rep.Score, &rep.LastUpdated, &lastFailure, &lastBan, &rep.TotalFailures, &rep.TotalBans)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("query ip_reputation: %w", err)
	}
	if lastFailure.Valid {
		rep.LastFailure = &lastFailure.Int64
	}
	if lastBan.Valid {
		rep.LastBan = &lastBan.Int64
	}
	return &rep, nil
}

func (db *DB) SetIPReputation(ip string, score int) error {
	now := time.Now().Unix()
	_, err := db.conn.Exec(
		`INSERT INTO ip_reputation (ip, score, last_updated)
		 VALUES (?, ?, ?)
		 ON CONFLICT(ip) DO UPDATE SET score = excluded.score, last_updated = excluded.last_updated`,
		ip, score, now,
	)
	if err != nil {
		return fmt.Errorf("upsert ip_reputation: %w", err)
	}
	return nil
}

// RecordFailure 记 count 次失败：扣分按 penalty 走（调用方传入聚合扣分），
// total_failures 按实际失败条数累加。count <= 0 时按 1 次处理，保持单次调用的语义。
//
// 为什么 count 单独传：判定层按 IP 折叠成一条 UPDATE，penalty 是这一批的扣分总量，
// 由它推不出条数（扣分值可配置），若仍写死 +1，「失败次数」就变成了「失败批次数」。
func (db *DB) RecordFailure(ip string, penalty int, count int) error {
	if count <= 0 {
		count = 1
	}
	now := time.Now().Unix()
	ctx, cancel := db.queryCtx()
	defer cancel()
	_, err := db.conn.ExecContext(ctx,
		`INSERT INTO ip_reputation (ip, score, last_updated, last_failure, total_failures)
		 VALUES (?, MAX(0, 100 - ?), ?, ?, ?)
		 ON CONFLICT(ip) DO UPDATE SET 
			score = MAX(0, score - ?),
			last_updated = excluded.last_updated,
			last_failure = excluded.last_failure,
			total_failures = total_failures + ?`,
		ip, penalty, now, now, count, penalty, count,
	)
	if err != nil {
		return fmt.Errorf("record failure: %w", err)
	}
	return nil
}

func (db *DB) RecordBan(ip string, penalty int) error {
	now := time.Now().Unix()
	ctx, cancel := db.queryCtx()
	defer cancel()
	_, err := db.conn.ExecContext(ctx,
		`INSERT INTO ip_reputation (ip, score, last_updated, last_ban, total_bans)
		 VALUES (?, MAX(0, 100 - ?), ?, ?, 1)
		 ON CONFLICT(ip) DO UPDATE SET 
			score = MAX(0, score - ?),
			last_updated = excluded.last_updated,
			last_ban = excluded.last_ban,
			total_bans = total_bans + 1`,
		ip, penalty, now, now, penalty,
	)
	if err != nil {
		return fmt.Errorf("record ban: %w", err)
	}
	return nil
}

func (db *DB) RecoverReputation(recoveryRate int, maxScore int) (int, error) {
	if recoveryRate <= 0 {
		recoveryRate = 1
	}
	if maxScore <= 0 {
		maxScore = 100
	}
	now := time.Now().Unix()
	// 不更新 last_updated：它是清理调度器判断留存期的活动时间。恢复是每小时一次的
	// 后台动作，不是「这个 IP 又活动了」；跟着刷新会让保留期从最后一次恢复起算，
	// 分数回满前（最多约 100 小时）永远删不掉，配置的 history_retention_days 失效。
	result, err := db.conn.Exec(
		`UPDATE ip_reputation 
		 SET score = MIN(?, score + ?)
		 WHERE score < ? AND (last_failure IS NULL OR last_failure < ? - 3600)`,
		maxScore, recoveryRate, maxScore, now,
	)
	if err != nil {
		return 0, fmt.Errorf("recover reputation: %w", err)
	}
	rows, _ := result.RowsAffected()
	return int(rows), nil
}

func (db *DB) GetAllReputations() ([]IPReputation, error) {
	rows, err := db.reader().Query(
		`SELECT ` + reputationColumns + `
		 FROM ip_reputation
		 ORDER BY score ASC`,
	)
	if err != nil {
		return nil, fmt.Errorf("query all reputations: %w", err)
	}
	defer rows.Close()

	var reps []IPReputation
	for rows.Next() {
		rep, err := scanReputation(rows)
		if err != nil {
			return nil, fmt.Errorf("scan reputation: %w", err)
		}
		reps = append(reps, rep)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate reputations: %w", err)
	}
	return reps, nil
}

func (db *DB) GetLowReputationIPs(threshold int, limit int) ([]IPReputation, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := db.reader().Query(
		`SELECT `+reputationColumns+`
		 FROM ip_reputation
		 WHERE score < ?
		 ORDER BY score ASC, ip ASC
		 LIMIT ?`,
		threshold, limit,
	)
	if err != nil {
		return nil, fmt.Errorf("query low reputation IPs: %w", err)
	}
	defer rows.Close()

	var reps []IPReputation
	for rows.Next() {
		rep, err := scanReputation(rows)
		if err != nil {
			return nil, fmt.Errorf("scan reputation: %w", err)
		}
		reps = append(reps, rep)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate reputations: %w", err)
	}
	return reps, nil
}

func (db *DB) DeleteIPReputation(ip string) error {
	_, err := db.conn.Exec("DELETE FROM ip_reputation WHERE ip = ?", ip)
	if err != nil {
		return fmt.Errorf("delete ip_reputation: %w", err)
	}
	return nil
}
