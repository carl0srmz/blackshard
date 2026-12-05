use blackshard::clamdb::native_index::NativeIndex;
use std::io::Read;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut index = NativeIndex::new();
    index
        .load_from_directory(std::path::Path::new(&args[1]), Default::default())
        .unwrap();
    let rounds: usize = args.get(3).and_then(|n| n.parse().ok()).unwrap_or(3);
    let mut files: Vec<_> = walkdir::WalkDir::new(&args[2])
        .into_iter()
        .flatten()
        .filter(|entry| entry.file_type().is_file())
        .map(|entry| entry.into_path())
        .collect();
    files.sort();
    let mut samples = Vec::new();
    for path in &files {
        let file = std::fs::File::open(path).unwrap();
        let size = file.metadata().unwrap().len();
        let mut sample = Vec::new();
        file.take(64 << 20).read_to_end(&mut sample).unwrap();
        samples.push((
            path.file_name().unwrap().to_string_lossy().to_string(),
            size,
            sample,
        ));
    }
    let mut best = vec![f64::MAX; samples.len()];
    for _ in 0..rounds {
        for (at, (_, size, sample)) in samples.iter().enumerate() {
            let started = std::time::Instant::now();
            let outcome = index.evaluate_patterns(sample, *size, &[0; 32], None);
            let seconds = started.elapsed().as_secs_f64();
            if !outcome.complete {
                eprintln!("INCOMPLETE");
            }
            best[at] = best[at].min(seconds);
        }
    }
    let mut total_bytes = 0usize;
    let mut total = 0.0;
    for (at, (name, _, sample)) in samples.iter().enumerate() {
        total_bytes += sample.len();
        total += best[at];
        println!(
            "{:>9.1} ms {:>8.1} MiB/s  {name}",
            best[at] * 1e3,
            sample.len() as f64 / 1048576.0 / best[at]
        );
    }
    println!(
        "total {:.1} ms, {:.1} MiB/s (best of {rounds} per file)",
        total * 1e3,
        total_bytes as f64 / 1048576.0 / total
    );
}
