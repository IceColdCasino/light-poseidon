//! Known answers for BLS12-381 Poseidon, 1 to 16 inputs. The constants behind
//! them were derived independently with the Poseidon authors' algorithm.

use ark_bls12_381::Fr;
use ark_ff::MontFp;
use light_poseidon::{Poseidon, PoseidonHasher};

/// Entry `n - 1` is the hash of `n` zeros.
const ZEROS: [Fr; 16] = [
    MontFp!("0x06370215ae802193968387eff7cd6ca32ade8e87144f48ceb53c047d4e22ee46"),
    MontFp!("0x720772992425c4618eaf8a7ff4b6ad5333a76fe17dd3624e2329a57dfaaa505e"),
    MontFp!("0x0609a34c838e1843f4f36babb91fb42f98460d7e62b430b9cd94b6e641809b0b"),
    MontFp!("0x1da80fff7a6215738a8ac3eaea161c012dfeb9e4b1ec1f0fd507cbb6add6f1bf"),
    MontFp!("0x2912bd003311b484a1531136b3764ef3e24e597082aadfd8ade4267fee49c124"),
    MontFp!("0x2327d2c5eb1ecc49b6c06b183f01d363b7a8b84a697f0ff8a6b718f881ff6811"),
    MontFp!("0x0e4b36c91ec235d01f9e458ec3dca684c672377f9d419f2c5af8d3f189a0a536"),
    MontFp!("0x26d2608c7139a894b611264d6e9d583e360ceea6364eb8256f00d6b98fc3cb98"),
    MontFp!("0x49951894b6c0d2d4ee54ebd794d7a9994c228cafa1e93e5780c04bf48dccfd73"),
    MontFp!("0x62e3923b8988300cf9b8ba828b93a605d4977a784f4ba1ed483c468bd5a519e0"),
    MontFp!("0x35464fd6c9d2a6853a545fd7b36bd19c616e4b416a8a61721ba42e260f6a8fbc"),
    MontFp!("0x0607ecbcf1331578931b7ddd1e30601a5c669683647dea322b0b5a46dbb23a98"),
    MontFp!("0x6f64f39582b31b97b1989edb9f71ed79c985d6034b6c22b1361e81d4ec400f19"),
    MontFp!("0x2c1932d680adbe363c0ba1b72126aa040b89c78d65ad67d771a0c5bc42a5d6a9"),
    MontFp!("0x1bbcf6ca506242c9a0a3a6ecb6d78ef38f5bfb5429a80c4e263d853070fcc0b5"),
    MontFp!("0x1db1454109c3e26917d9f0276dfc3a8720d2f2a345590924a0cea1742f9500a0"),
];

/// Entry `n - 1` is the hash of `1, 2, ..., n`.
const ASCENDING: [Fr; 16] = [
    MontFp!("0x49a66f6b01dbc6440d1a5f920e027b94429916f2c821a920cf6203ad3de56cea"),
    MontFp!("0x3fb8310b0e962b75bffec5f9cfcbf3f965a7b1d2dcac8d95ccb13d434e08e5fa"),
    MontFp!("0x5ad8bcfa9754b5bc043cc74dea65ae15e3fdb0c2295970aaacfc116c802d9895"),
    MontFp!("0x2ebfd520dd8b5f26dfdc74e4ca0861495e119e6b43f7df3369dbb2f190cd5866"),
    MontFp!("0x2c0507691a38c8c109572be56878c10a34a741fafe3e6d04c3d1e0be60ddd781"),
    MontFp!("0x0d3657ac5a7d8eb36ae12e6478245844545b96028c9c07ed6a0b873e3ebdab9c"),
    MontFp!("0x0d289898ad140e619c45ee26e5fe5fed19087afdcaf23f366a4c4feffafa2ade"),
    MontFp!("0x21f9e7663e8fd410b78d7512235dca84c6623a2a7464a3a1ef2ed3d6b97266b7"),
    MontFp!("0x66a3bf5bf93eb5d9c9e97c3bcde04cb4e571b1927c7684fb3e58342abf308f0a"),
    MontFp!("0x2470944ed3279b9d3bc8215681c601cca7274c744a36a6ed39c6a81826502218"),
    MontFp!("0x38112b1bdd1fa2ae5a98f4f0759f5d5388cdc98e8b1ee61fa1093c2375961f57"),
    MontFp!("0x675cd84cb0c7f2768e7510fdbb6d795334f5ba11408851b8b7a4e9f16b151712"),
    MontFp!("0x2a93d1c62eadb823adfb2902e7426da947eb0e66cd50c4fb7bb2a14d3c16e3ef"),
    MontFp!("0x178516f4530b109d19a297346060c16dbc4df72868a59dc757c1166abb94a78e"),
    MontFp!("0x014186f2f1e998d94d270c1c71535511c1ae734d46a9089df19f2b2b92fd29c4"),
    MontFp!("0x39298a8afdcfa92f3aaee2ffc35c744f848f45050d2579a3e2a21701a9aaa252"),
];

/// Entry `n - 1` is the hash of `-1, -2, ..., -n`.
const NEGATIVE: [Fr; 16] = [
    MontFp!("0x11461914c9b0690ef226e8fd2b22fa59b638dd874878ec90a99e2c68f9f4553b"),
    MontFp!("0x46429ee143069cff49fa01342ed2edd4a3bb2694d8d7e736a60c67434e837244"),
    MontFp!("0x2e079e05f49bb063a65488cea29a5156d991dbf63ff6d34eab0f7ae3133ca33e"),
    MontFp!("0x4ca5e2a0884a9f83619e46e587d5a0d92a196f3537416c0fc32be1d86f46ecae"),
    MontFp!("0x5c443015a186877018e5d5f4d4c06bb3936b4a60c43ecbaeff89c8aa4ddbe190"),
    MontFp!("0x5d6b96fff04f0dc9216dc48c94387ba4f9664411e5f01d021d32f4d4c5a6f275"),
    MontFp!("0x061050efd26b289481335e29f34946919e6cc3bdedf5ea77f45950a20e5455d3"),
    MontFp!("0x24f3c54a4457a3ce9721bd5c6f448b809b601fc5ac595b37634c63c5b18a040d"),
    MontFp!("0x2c7d6560dac9d46676f870be92c2aae5f4e09172890a5e2238a5e036e8d39c2a"),
    MontFp!("0x412b4612736945d3e88a36306c25738d0b1083ff16f7fffad9f153d9757c2917"),
    MontFp!("0x0544294451f0fca2728ce05a20c5105142145c0ddb38f72d49f86299945d68a4"),
    MontFp!("0x6e1f1824830ed54ad02a9fd27eaef19f67975d8e8cd74d7e8a621c0c28968401"),
    MontFp!("0x5c3f689b27ff4fea888f01725f2579e0408651c82199b7611ac28f54c7c2b335"),
    MontFp!("0x6ba3c5fc5ad1bc2b08dd345af6457c6acb2823c34d646e776daec2eb68dfd403"),
    MontFp!("0x6bd4d9e3bafd0c25ac55a5150f99a8ac7d671bbf4e1ae47824f8b25816abfe49"),
    MontFp!("0x305ea6c147f3e0995e5222204f6c75502215496c34a70d566d6731e720db24b8"),
];

/// Entry `n - 1` is the hash of `1, 2, ..., n` with domain tag `n + 1`.
const TAGGED: [Fr; 16] = [
    MontFp!("0x46c148d6e4fa53c040803cb63c0061037bab310faca1cfb124e811b575427c61"),
    MontFp!("0x2ef1bd6a7ce61b64296f480a062f06c71c73e3e392f7a225d03e041db9dfbd96"),
    MontFp!("0x05599f7176ce7c1629ef1402b7bc82eba56a289c1dd9b24c6d0976005fb19a1f"),
    MontFp!("0x6555edd753e92b420ec58a5aeea7baab211cc38a44f3c8b34f46ce51f5c93c18"),
    MontFp!("0x649c523108c52150a22b6340a7a2fde0119b2b16178aa68bc3afb2b9425b59ce"),
    MontFp!("0x0a1377376db2a5376b24d31ff6fcd234131e5286d427176511eb01f35a9edcdb"),
    MontFp!("0x702f909cece1958ae9b169653e8ac34c62ceeca4650b504cf96e6bddf6d9208b"),
    MontFp!("0x25014514bffd58acc840ad77039a85090b3ece0b8c6138a0b8fe38c816e09d91"),
    MontFp!("0x1f2de2045d05bada92027c628aa4b9921fe5d03dae57b411dfe10e8465d26842"),
    MontFp!("0x5de3fbd6a6bc807e121a3a4e6094b0697f8fc44c3ebf52e644350310857343c0"),
    MontFp!("0x594e22e8e7cff58710dcdb845fb3eb3f314a8e8dd5bda0f2987874e06f8452c6"),
    MontFp!("0x107e875d898974fa11b4ed47ccb2353b6236f9207db42289b270157d8ec8e360"),
    MontFp!("0x5fee57c039c78a12351a826ebabf7b8b3aa14e6971c0029951ab48c1198d389e"),
    MontFp!("0x0f5ecdc0a70da2682f7afc5673f7313be39e61f85afbaa909660e9898218b7f0"),
    MontFp!("0x6cdbde1789a2b252462acb4cd123dc7037ccf12677bb90115120d47e3689f5f5"),
    MontFp!("0x338890b3e6ce14ec70bb68f193c01cb9cd5f7ffb850064cb86d29bcc11f2aa65"),
];

/// Hash of `1, 2` with 57 partial rounds, as in the authors' published
/// `poseidonperm_x5_255_3` vector. A different instance, not a valid answer here.
const ONE_TWO_57_ROUNDS: Fr =
    MontFp!("0x28ce19420fc246a05553ad1e8c98f5c9d67166be2c18e9e4cb4b4e317dd2a78a");

fn ascending(n: usize) -> Vec<Fr> {
    (1..=n as u64).map(Fr::from).collect()
}

fn hash(inputs: &[Fr]) -> Fr {
    let mut hasher = Poseidon::<Fr>::new_circom(inputs.len()).unwrap();
    hasher.hash(inputs).unwrap()
}

#[test]
fn known_answers() {
    for n in 1..=16 {
        let inputs = ascending(n);
        let negative: Vec<Fr> = inputs.iter().map(|x| -*x).collect();
        assert_eq!(
            hash(&vec![Fr::from(0u64); n]),
            ZEROS[n - 1],
            "zeros, n = {n}"
        );
        assert_eq!(hash(&inputs), ASCENDING[n - 1], "ascending, n = {n}");
        assert_eq!(hash(&negative), NEGATIVE[n - 1], "negative, n = {n}");
    }
}

#[test]
fn known_answers_with_domain_tag() {
    for n in 1..=16 {
        let tag = Fr::from(n as u64 + 1);
        let mut hasher = Poseidon::<Fr>::with_domain_tag_circom(n, tag).unwrap();
        assert_eq!(
            hasher.hash(&ascending(n)).unwrap(),
            TAGGED[n - 1],
            "n = {n}"
        );
    }
}

#[test]
fn differs_from_57_partial_rounds() {
    assert_ne!(hash(&ascending(2)), ONE_TWO_57_ROUNDS);
}
