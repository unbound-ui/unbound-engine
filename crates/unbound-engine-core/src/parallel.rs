//! 可选局部并行计算入口（护栏 4：仅限可证明无数据竞争且保持确定性顺序的热点）。

/// 启用局部并行执行的默认切片最小长度阈值（避免小批次调度开销）。
pub const DEFAULT_PARALLEL_THRESHOLD: usize = 256;

/// 对只读切片执行可证明无数据竞争且保序的并行映射。
///
/// 当开启 `parallel` 特性且切片长度达到 [`DEFAULT_PARALLEL_THRESHOLD`] 时通过 `rayon`
/// 并行计算并按原始下标顺序收集；否则在单线程确定性顺序执行，两者输出逐元素一致。
#[must_use]
pub fn par_map_deterministic<T, R, F>(slice: &[T], f: F) -> Vec<R>
where
    T: Sync,
    R: Send,
    F: Fn(usize, &T) -> R + Sync,
{
    #[cfg(feature = "parallel")]
    if slice.len() >= DEFAULT_PARALLEL_THRESHOLD {
        use rayon::prelude::{IndexedParallelIterator, IntoParallelRefIterator, ParallelIterator};
        return slice
            .par_iter()
            .enumerate()
            .map(|(idx, item)| f(idx, item))
            .collect();
    }

    slice
        .iter()
        .enumerate()
        .map(|(idx, item)| f(idx, item))
        .collect()
}

/// 对可变切片执行不相交元素的原地并行遍历（由 Rust 借用检查器保证零数据竞争）。
///
/// 每个闭包仅访问唯一索引与对应可变元素，适合大群局部更新、骨骼矩阵批处理等热点。
pub fn par_for_each_mut<T, F>(slice: &mut [T], f: F)
where
    T: Send,
    F: Fn(usize, &mut T) + Sync,
{
    #[cfg(feature = "parallel")]
    if slice.len() >= DEFAULT_PARALLEL_THRESHOLD {
        use rayon::prelude::{
            IndexedParallelIterator, IntoParallelRefMutIterator, ParallelIterator,
        };
        slice
            .par_iter_mut()
            .enumerate()
            .for_each(|(idx, item)| f(idx, item));
        return;
    }

    for (idx, item) in slice.iter_mut().enumerate() {
        f(idx, item);
    }
}

#[cfg(test)]
mod tests {
    use super::{par_for_each_mut, par_map_deterministic};

    #[test]
    fn parallel_helpers_preserve_exact_index_order() {
        let input: Vec<u32> = (0..512).collect();
        let mapped = par_map_deterministic(&input, |idx, &val| (idx as u32) * 3 + val);
        let expected: Vec<u32> = (0..512).map(|i| i * 4).collect();
        assert_eq!(mapped, expected);

        let mut mutable = vec![1_u32; 512];
        par_for_each_mut(&mut mutable, |idx, slot| {
            *slot += idx as u32;
        });
        for (idx, &val) in mutable.iter().enumerate() {
            assert_eq!(val, 1 + idx as u32);
        }
    }
}
