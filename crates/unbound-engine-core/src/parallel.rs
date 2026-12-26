pub const DEFAULT_PARALLEL_THRESHOLD: usize = 256;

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
