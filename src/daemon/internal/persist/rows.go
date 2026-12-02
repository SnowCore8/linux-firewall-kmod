package persist

import (
	"database/sql"
	"fmt"
)

// collectRows 是 persist 层唯一的「逐行读取」骨架：把每行交给 scan 转成 T，
// 汇总成切片，最后统一检查 rows.Err()，并负责关闭 rows。
//
// what 只用于拼错误信息（"scan <what>" / "iterate <what>"），取表名或其等价复数名。
//
// 收敛成一处的原因是漏检的代价不对称：漏掉 rows.Err() 不会报错，连接层的中途失败
// 会被当成「正常读完」，调用方拿到半截结果继续算统计与推荐，看不出任何异常。二十
// 多处各写一遍时，先抄漏哪一处的检查纯看运气。
func collectRows[T any](rows *sql.Rows, what string, scan func() (T, error)) ([]T, error) {
	defer rows.Close()

	var out []T
	for rows.Next() {
		v, err := scan()
		if err != nil {
			return nil, fmt.Errorf("scan %s: %w", what, err)
		}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate %s: %w", what, err)
	}
	return out, nil
}
