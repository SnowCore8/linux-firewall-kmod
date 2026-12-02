package persist

import "time"

// runPeriodic 在独立 goroutine 里按 interval 周期执行 fn，直到 stopCh 关闭。
//
// 返回的通道在 goroutine 退出后关闭；调用方必须先等它关闭再关数据库，防止周期
// 任务写到已关闭的连接。
//
// 清理、信誉恢复与风险向量衰减三个调度器只有 fn 不同：ticker 的建立、停止语义
// 与 done 通道完全一致。复制三份时，任何一处改语义（加抖动、错误退避、首拍立即
// 执行）都要记得改另外两处，漏一处就是三个后台任务行为分叉。
func runPeriodic(interval time.Duration, stopCh <-chan struct{}, fn func()) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				fn()
			}
		}
	}()
	return done
}
