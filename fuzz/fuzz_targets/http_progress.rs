//! HTTP 读取循环的增量“是否读完”判断：与一次性判断一致，且与数据切分方式无关。
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: (Vec<u16>, &[u8])| {
    let (cuts, buf) = input;
    let mut cuts: Vec<usize> = cuts.into_iter().map(usize::from).collect();
    cuts.sort_unstable();
    let (inc, one, done_at) = hng_engine::fuzz_api::http_progress(buf, &cuts);
    if done_at.is_some() {
        assert_eq!(one, Some(true));
    } else {
        assert_eq!(inc, one);
    }
});
