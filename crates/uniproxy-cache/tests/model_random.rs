//! What the fuzz target `cache` does, with random bytes: see `model`.

use proptest::prelude::*;

use crate::model::run;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4000))]

    #[test]
    fn random_sequences_go_with_the_model(data in prop::collection::vec(any::<u8>(), 0..600)) {
        run(&data);
    }

    /// Few answers and little else, so that they meet: one resource, codings that repeat.
    #[test]
    fn sequences_about_one_resource_go_with_the_model(head in any::<[u8; 3]>(), ops in prop::collection::vec((0u8..12, any::<[u8; 4]>()), 0..200)) {
        let mut data = vec![head[0] | 64, head[1] | 12, head[2]];
        for (op, args) in ops {
            data.push(op);
            match op {
                0 | 1 => data.extend_from_slice(&[args[0], 0, 0, args[3] % 2]),
                // (Mostly answers that may be stored.)
                2 | 8 => data.extend_from_slice(&[args[0], if args[1] < 200 { args[1] & 56 } else { args[1] }, args[2]]),
                3 | 4 => data.extend_from_slice(&[args[0], 3, 1, 2, 3]),
                6 => data.extend_from_slice(&[args[0], args[1] % 8, 0]),
                10 => data.extend_from_slice(&args[..2]),
                _ => data.push(args[0]),
            }
        }
        run(&data);
    }
}
