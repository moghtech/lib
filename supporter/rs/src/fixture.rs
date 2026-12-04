//! Test data, for the tests of this crate and of apps: a supporter
//! key as a buyer would paste it ([`KEY`]), minted by the platform
//! for "Acme Corp" and the app `komodo` and signed by a test root
//! key rather than one of Mogh's, the answer a correct `komodo`
//! server gives for it and a fixed nonce ([`response`]), and the
//! test root itself ([`ROOT`]).
//!
//! And the same with post-quantum signatures: the test root given
//! with its ML-DSA-65 key ([`HYBRID_ROOT`]), the key for the same
//! supporter with both signatures of the root ([`HYBRID_KEY`]), and
//! the answer for it ([`hybrid_response`]), whose ML-DSA-65
//! signature of the nonce is another in every answer: compare an
//! answer with [`is_hybrid_response`]. A test trusts the test root
//! one way: under [`HYBRID_ROOT`] only [`HYBRID_KEY`] verifies,
//! under [`ROOT`] both keys do.
//!
//! [`ROOT`] is no root key of an app, so [`KEY`] shows a badge only
//! where a test passes [`ROOT`] as a trusted root. Never hardcode it
//! as one in a release, with or without its ML-DSA-65 key
//! (`check_root_keys` refuses both): these keys are public, and a
//! build which trusted their root would show a badge for anyone who
//! configured one.
//!
//! [`KEY`]: crate::fixture::KEY
//! [`response`]: crate::fixture::response
//! [`ROOT`]: crate::fixture::ROOT
//! [`HYBRID_ROOT`]: crate::fixture::HYBRID_ROOT
//! [`HYBRID_KEY`]: crate::fixture::HYBRID_KEY
//! [`hybrid_response`]: crate::fixture::hybrid_response
//! [`is_hybrid_response`]: crate::fixture::is_hybrid_response

use data_encoding::BASE64URL_NOPAD;
use ed25519_dalek::{Signer as _, SigningKey};
use mogh_pki::pq::PqPublicKey;
use sha2::Digest as _;

use crate::{SignedSupporterKey, Tier};

/// The test root key which signed [KEY]: its public key, as an app
/// hardcodes a root key.
pub const ROOT: &str =
  "MCowBQYDK2VwAyEA6kpsY+KcUgq+9VB7Ey7F+ZVHdq6+vnuSQh7qaRRG0iw=";

/// The id of [ROOT], as `root_key_id` derives it: the `k` of [KEY].
pub const ROOT_KEY_ID: &str = "fe812c12f3ab4ce6";

/// The app [KEY] is for.
pub const APP: &str = "komodo";

/// The key, as a buyer would paste it.
pub const KEY: &str = "qGF2AWFrSP6BLBLzq0zmYWlQAZCjwntqfMKx8EpdnjyPIWFhZmtvbW9kb2FuaUFjbWUgQ29ycGF0bG9yZ2FuaXphdGlvbmFzajIwMjUtMDEtMTVhY2oyMDI3LTA5LTMw.B569urTvMsFeTldR8Cmt9cnCY7SB81t_cG4-53VueFqF51BOmrAmoYk1o0toBHlUe0Z0WBpN2sGDEri4TVCwCA.NUVlvQ9tLCimq2RpjTvrr9t44m-zUjHDDVk5nymZQQw";

/// The payload of [KEY] (its first part), base64url without padding.
pub const PAYLOAD: &str = "qGF2AWFrSP6BLBLzq0zmYWlQAZCjwntqfMKx8EpdnjyPIWFhZmtvbW9kb2FuaUFjbWUgQ29ycGF0bG9yZ2FuaXphdGlvbmFzajIwMjUtMDEtMTVhY2oyMDI3LTA5LTMw";

/// The payload of [KEY], hex.
pub const PAYLOAD_HEX: &str = "a8617601616b48fe812c12f3ab4ce66169500190a3c27b6a7cc2b1f04a5d9e3c8f216161666b6f6d6f646f616e6941636d6520436f727061746c6f7267616e697a6174696f6e61736a323032352d30312d313561636a323032372d30392d3330";

/// The root signature of [KEY] (its second part).
pub const PAYLOAD_SIG: &str = "B569urTvMsFeTldR8Cmt9cnCY7SB81t_cG4-53VueFqF51BOmrAmoYk1o0toBHlUe0Z0WBpN2sGDEri4TVCwCA";

/// The instance public key derived from the third part of [KEY].
pub const INSTANCE_PUBLIC_KEY: &str =
  "tU_ASxS6_yGAysVMYx0NGCR6Swuntgu-uby1IaODjK8";

/// A nonce: 32 bytes all `0x01`.
pub const NONCE: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";

/// The signature a `komodo` server answers [NONCE] with.
pub const NONCE_SIG: &str = "_hTfDp5rVtAtRhe2i8vM7Hx3kLYN8ks4TnW4b5MjIsB1zLJwiKjEc1ENRo7q_nKN9utZXP12WNqGxVuVTLzQCg";

/// The `i` of the payload, as the revocation list would name it.
pub const ID: &str = "0190a3c2-7b6a-7cc2-b1f0-4a5d9e3c8f21";
/// The `n` of the payload.
pub const NAME: &str = "Acme Corp";
/// The `t` of the payload.
pub const TIER: Tier = Tier::Organization;
/// The `s` of the payload.
pub const SINCE: &str = "2025-01-15";
/// The `c` of the payload.
pub const COVERS: &str = "2027-09-30";

/// What a correct `komodo` server answers `GetSupporterKey` with for
/// [NONCE].
pub fn response() -> SignedSupporterKey {
  SignedSupporterKey {
    payload: PAYLOAD.to_string(),
    payload_sig: PAYLOAD_SIG.to_string(),
    instance_public_key: INSTANCE_PUBLIC_KEY.to_string(),
    nonce_sig: NONCE_SIG.to_string(),
    payload_sig_post_quantum: None,
    instance_public_key_post_quantum: None,
    nonce_sig_post_quantum: None,
  }
}

// The long values of the key with a post-quantum signature, as
// macros: `concat!` joins literals, not constants.
macro_rules! hybrid_payload {
  () => {
    concat!(
      "qGF2AmFrSP6BLBLzq0zmYWlQAZCjwntqfMKx8EpdnjyPIWFhZmtvbW9kb2FuaUFj",
      "bWUgQ29ycGF0bG9yZ2FuaXphdGlvbmFzajIwMjUtMDEtMTVhY2oyMDI3LTA5LTMw"
    )
  };
}

macro_rules! hybrid_payload_sig {
  () => {
    concat!(
      "GwUp7q8WT17xD8mlmI3hLPvrKOp7IvpZz0wHsnx4Nu6fuVw31C3KBu9_BrZGqhQ8",
      "N0nH-eJLjwXMIB8owe19Dw"
    )
  };
}

macro_rules! instance_private_key {
  () => {
    concat!("NUVlvQ9tLCimq2RpjTvrr9t44m-zUjHDDVk5nymZQQw")
  };
}

macro_rules! hybrid_payload_sig_post_quantum {
  () => {
    concat!(
      "z5cq8WV5TgQfujOyUtRFvI96sE_wyalPDgW6L-R-PR2RJLhO7qXtfw7dr8WLzxQf",
      "MKitfvA608VElXstmdigQBDMOAIRJ4oqK82tWmJ1YLpeE5d_0lRxk39Tgj8dke_1",
      "owEARSzIRKtHrzSnxVpFXiZlgP3aJoEIjufwHY1lXMRErtB-1HUAo8lW-WCh8vr2",
      "ie0HDn649e0HrId8Nen9n6CtFkTPnzacvpnFVeEJ_96HCUwsxu_LsjbWbfYaYvQf",
      "lu1ydHmI97RjcfVkEp8cgQR0kdudsHBXa-uTwz4qRPTz5G6j8eJEEJO9l9sBeEcH",
      "lXsAf5t_cgkK2K2lthczmIBMPhYaLY9GJ3eX4nNQ1KDPRiK_EzlhS5vjLkW6jSvc",
      "Gg9hQM6A4eoSbYGTqdeVyfEiNdZxzXR9NpdP6xFNde4iGy_7mJTkE30HGohPqQcd",
      "En12Pf1ztAgbxcGpKzOeVmoAgcXQK8RA2_nxKnHxxPyMLlcl2LsOnBx9Z634BLvs",
      "Te_Gm-WxfaWSDMWW34TU_fwCcGNkLThcya-VB0_REC4eAIyKaXDqzAmgFnono2fK",
      "lcNN_aUf0hS6anJGPpl5a59zaVop6t89snaA1CIo6Imxl2ayK2gfXjoe2F6ei3kx",
      "Pre1KyHGef3h-Rb8tNIuiPI8vMmNozcZ54ZLoh28D7CDovoNOFeuD2ygdStNEaeU",
      "dc_GLRG440kQFvkP2waBLeE2Nlm9U0lOSXZ03TSEPzJuinIhxoFIAVPs8DWgY5tc",
      "cKirnllgKgx6Ib6NXjlSntTMfrW1DBH9Nh6R0aPUO6lszbasq1P9rut-H_LmrWI5",
      "oNli9y4b3TtLBr4BMZ3c1PkGm_9_TmoYGMHVyzZQQMLs2abSxiFJfNlHuwWjk5DS",
      "nLi0Retox16fRrDQkExWObSGcFte8VkIT5gFQnMxlwrZ4feXQ9AcMkBN9ifyZh8M",
      "rY5MQoStx0NVlkviExjOoZG_5IonIzD2y_MHmjDNxLpr8lD6wch5eV1z_CG_1bQc",
      "Ki5D0KoCWQIp6p128n7Udnrvk5cASonusxOdqJU3hcIxbuE3TeSXkUnbnJKrTCBP",
      "tIBuYkytU6K3lcQpXdPoWx2pYdxjKbHOnUNlPstrnsoDjiw2K5HYpO7S6ldVZ9q-",
      "QF7JDboz0KTRsOXgeZmvQ79NOM5x91rBOHfpjnHOC7BZDkNV55BWHWtfQmh7_0Ww",
      "svwk3wBtrqoKUZ81NbqEawRJyAQEENDmYmcr5q2L5lS-z5PsbWMQlOa9ri6Y3WzR",
      "HaP44FiSlKSyEqfNoGVfhbhOqhRjKRxXwI6F-4SxzSXS6yR_j7TbrhLvPxljFhk0",
      "8qU4GMJSkUkAyIAlfQVEbEL-IAZFZL1kqQaI_LLP618Z59Hl0vPiPHxe8nV0oOoS",
      "w3sy2FaRVQuQxr2SmwhYhwhPkxy9TJwi3aN7yZmK3EUCySF68cwEL-tK9R72CbVb",
      "pSSwJPfplayN_jPdLPmUWD5kqsl38xPPvaad1EJEXwjFM6wDcBSIFqGjN65iLNL5",
      "1od6NVdoe4yhyiHCN4ZyEFXP0n-WfVQ3u6HSbRkpNv22l0hORFr9JAtmbdsbSgfy",
      "uUNrT5VE6xYFnXi8SHl_7vX9dHSLsRkGj9Ck6XxzW6k32liYJFyslYwicUXFZAvZ",
      "jQtEnY0qlOJzSI_FEcMujckbsKy6jxmbNG5YOkUlM3JT5jaAlXZXA5W0PiJaDzRe",
      "yY0FQ4bvjNtGZvLy78pBhMkXqT7zW3RZCMg1wQDO747PfXSWudzhh3l7n17V_zyI",
      "e13RU8JmuCM7xvSNxcZFXhKbJZNc8buzAiByM5c50XueYG57JuDXRgrBBFBsxlcY",
      "M85vUkrL1y5UGB1HPJ5t9gJtEcjBWuTSAkS2IBcJ9keJ6a8ykxsfzmUqfFjJXCf3",
      "r7739JOKZQJtRDpY5ER_sw93n_8S4qCjjdDfbRfoksfRExojRbTuvHWFnqM2FYlH",
      "u3vJBDLskhwBCRlku-v59C9orheKZ1VO9nfmJ3B631ED7yRK5hZ_08ghMHPJbmXl",
      "Y3DwurCMq-9qoyCM0y4FWQ4nGjcXoYiGuCfoNqKEFhlEIhZoMA-rh_CW13n5p2sq",
      "GtdsruiwmU2Z7J6ZgSPXm2u7XWhI6AQ1mqfU5bvy3yY4SUYWTkO1gscJLVspCOpG",
      "o9TCI8QqSQh2WOIS3FS9wf3YzV6qKEPffWcNEJQZtSCduBa5gHOvHUFo9eJeXFsL",
      "a17FntpOdtunUnNsywkn-O4shfwbNdFME6BzsnP11PupAx-dmi1ZxxmjebmotfBe",
      "LaLLZmr5syJ8rbDrtKrNDyN1utUXXa4aETuZaWf9sGH8qPAVvYuO454FY7xxyypW",
      "sHTyXzqchlbqaEbYZqCZo47MhLwUSGVltA4AahyBTrfAH2a2vfhz75FJZjzA2wKs",
      "nBASCztjCh06CNrxUJM9gcaXIyP2l_d1AvIZCUORf-loiSj-2cTY_czPWyU_1jEV",
      "Kb0DCkDQrf1tH4gL6SeWxQCKAsLkwKcxndwOeDOtQotms0VQEWLFdJ9zBnF_hP4K",
      "BWzyhlMLjLAxqNPm6V8QbOTixuXFH51O7jnIXJXML5M9ll0ff7xmZNiknFgsxl7-",
      "flB_j-Wl9sx0HXVvz0oV6GboNUKXX2LB6oI1ZRunz85ggemLhUO23zPcu-ZSN8bb",
      "0AE0UgrcJFGo3B23VNgQ1UFH0NrT9iDSHeMvPXCANOzRbHKnB9j_FB5diJJ9wOyu",
      "E9MbUy78n-fhbD6GpuPsLtpQMS7o-5Ei_CictgbQNxCIgz59NmkLBw44YhspoFHu",
      "jbelFwzB7t2k47gnvt5eyAPG0BCefb8sleDcAoEpjJsOXPLyRQVAW7_4bCeZ73N2",
      "dWswe8iP4TkDR6tyC6UEM6cKOtidBaCak-4bhnLwvTJscSRIBSYnyM-Kw8O83rif",
      "CEMsCOFeAvW5sk1hWkj-iiiGwYsrSa_TO3wrWvI43UX3BGbAc1iFJCNhjFOjjpB-",
      "H6TSJko6iyzaDMP0XvMWv0Ha-Zb0kxVv6Yw6LXFnJWpjzbEaCGNuLfvUxL9OezH_",
      "_uFDDaE54BILYGcRvITgwrj4D-YPANK7GmaTvAyvPH9IOvdpXgKr5AOoOEL_hpOE",
      "I0az8ZVrHedXUSDUU5ylJlIdXNU1491QM20okurNOiFw7RtvNCF7myvOiJxa0P_z",
      "FGkFwHW-xW04t2UwZarIidxjlFfM7I0-vkplOYCYVvu_pNkR6BS996u1yP1Jtkzv",
      "7PYfgz9GeceO8hGxglDZgmO3WxlT5Z1tdpwhMQlcxabV-yPjoQicwyjEPZmCKqJH",
      "KIG_qCtFAONe0FKd6k07aCWUWwUqXiuwWbGmUJIfBP2MhyEqDnAC1mmbYoMQFPYM",
      "Un4WJ6E2SutGzpbvsSZX_cL3GwMhJFOzSF0kHMlOc-hCTE9PpiRKiJj8UdNh1Q1Y",
      "-I_yxxCE79CKcUAyoSwvVLBseUqUgE2JDbRKwwR5N9xOn2qCoZNC1yEUkHAWE43M",
      "IqjQ4KSxpIeYl_INNyN-xmrKi8cjHLV0A62H9kk3RFljP2zuWcFzkjurkctYc5d8",
      "0O0EAq_Jl1WQS1ucOgkKOv6r2V-8LfU4kUKeQwlnUHjw0ib6KWCRGET4e_oU4n1h",
      "cMeQNL82FHlU0J5RIPUleXbKl35Q4HNS9hpu6Kw_2mitsGjMpSEwfGQiOeRusOG0",
      "mEuUby88f-Ed3n89g8Btr9NXgqOtwBn-7ABDGt2aORW21m5pV1y6btdA0--Gzi2e",
      "5XFAGRU8B8Dcujb2FF6aLMC1WKDKWJ__wUDopbbico8hsoXKjH8-EKB-kswkv87b",
      "V6Boz4b1f6aDn32w05k_olAomdP7RVyeDUZ1OIRFjuWOl3s1U5NEsobbdcXMx3bc",
      "mCq81frztbhJsMpbWYoPUjEtoZyLYW7ImncippHVnvrg4GUxkjF6-KhPIDnJt9sU",
      "17YB-EqrgYcBaitC5ehzAbtXt2YEHFb0Ste5o9Q2IcdkbET9sux-4Sv91i9_qyeT",
      "pcd48Xal_EJBrLB4NYVAtzWc5mf1-LFjVVdXeQ1SvN7MP7h5S50JgPFulkZO5nTM",
      "Cop3DpHkcqGjX7UcRxmCMIqPrWkhogdwfVO2pEhsiKumySWH5Rn0F2p1Ir4kemNh",
      "facYNKqhOGCicF1DRXWag8mqNiQas5QAG_YaQG6hbv-BXX_IUnftRdan-K2n8EZj",
      "8ZSEGpzUnlVTV3ZbqndPBdjuYfaPYvY9FmRgQi9pE2U-YqYQ1NtQVFyHWwGteVcc",
      "4xs0zEoJYxQg2fwBuKA1-bqw1MDPQAtGBLZVbPL9wTJBZpDaDRosM2Vmncm81vn-",
      "CR8nNVGSAAQeR01Oc3x9q8X_ccfyAAAAAAAAAAAAAAAAAAAAAAAABAwQFiIl"
    )
  };
}

/// The test root given with its ML-DSA-65 key, as an app hardcodes a
/// root key which signs with both: [ROOT], a `.`, and the public key
/// of the ML-DSA-65 key derived from the seed of the test root
/// (`hybrid_root_key_of_seed`). It has the id [ROOT_KEY_ID] too, and
/// no release trusts it either.
///
/// Under it only a key with a post-quantum signature verifies
/// ([HYBRID_KEY], [mint_hybrid]): [KEY] and what [mint] mints are
/// refused.
pub const HYBRID_ROOT: &str = concat!(
  "MCowBQYDK2VwAyEA6kpsY+KcUgq+9VB7Ey7F+ZVHdq6+vnuSQh7qaRRG0iw=",
  ".",
  "MIIHsjALBglghkgBZQMEAxIDggehAAITnEmwQWuFQbifMdScYR3n6c5ovhR5ZU+m",
  "my4KrnijCEoLISzJRZVTs9PRnmGYsmVN/P400vOop49AjQg1K3ZmEM232QKE12va",
  "N6QB6J8Us/1i//3dP+SCAw2JiBl/AZ48ptRPOPpwuTc6l1a0ho9y6hjJhlQpTWJw",
  "x4AwAUCEmWqxX1NYa/n9ILryrPu2+YqSIsvk/FMZEmL/0Hn4xxM+RP79dL3BHEa9",
  "qfyEklkw9a33lRxroNDlWYTYs/V7bTYc0hiCXoOGA3Dkh593vHrP7EbXH+auTH4w",
  "CmADpry6GWRKcSwQWLV4h3Llu+9p8BK2X6qp3YiFiQP98RZptGvQf72XnSBiSBwo",
  "G0NZ6/uxoQGvrGT4lqc8udyu38QkYIvq/bSRBDWQhoroeDGhC/ELpm3J1lerKxP4",
  "uCMz+ilojBNSyPtzCo1QBhhnQOVuXhspEYAr3pyZ6qfaf+gHANiBxy0Zn5DEXm6V",
  "JsNCIE6YSMPkuVB8JQyEbVw3wEfeOZ4l8oyKpUIjtYhA4SOU2mIRNuqmsFKshYZT",
  "VsG24EIWRF4688ya9Knhgj+7EiWu9eXp2v1845YXmSKx2dIKdzG5qarY2fPtG5Nf",
  "oSh8TJWhbxkc7F6gkaOB6DeUTGZmvcnmjkbwvS6JjVtrA03oS/CUZOfwM8NDzL4A",
  "6tyf94Pk5L0T8CWprY+h3PbJxDKEWChgdnP0iq1kEP7wtsD28GgLv36bGzo/weAN",
  "0ubRVcSCfS6qRKAW52CEQsJBC1X9ZVuT6Z2sCULrzwLWmSrzIjU8yWSZRcosVs3C",
  "t2z/jSYTkNF8f/rCvm7LnOLYspbAdEyYZMiVIHEn9VGHOQWaIZsOpqH2M6MKgJGg",
  "gevgSW2iw0lFFBm6iC/DP6znfoThYQ2ponFbbwJqrvwoxqFRkVbNnC89xqAJ07qH",
  "MBNY2gbtdGdHw86+Wvp4u+03BDOSj6KUvMFe6Jy7wRbL00eNhkOn/b/rrbJUB9o4",
  "GKA7ZvigiKBE7tc5la+8vVXeuvxX7DafLpqIrf/AGKoDoXa+Y6eJ9ELAfeLWOA+j",
  "vPzE3ULidDWUjrpJStsBRHoxEmV2roZN+TiS00nueaRley59NigBpr4M/JEDmX6T",
  "i6o3zivqtfs0AXBAy4NIODKaTxUv262c/ZzihP5SN/n1g6xfkFxjxiFKJXiI0g24",
  "0Fivsjx5/Ks1gYJDhkY99CLCDayZJ4Db+XD4Ef/CrgM7it5Wds+k810o/JRTuBxJ",
  "YCKJ95OWPFXJHpxUcvdP+18MYLzVx2y0csAqKfTmaOZqTDUWH8/gOEPT1uS+jnj6",
  "cu59hKzz3AXMPj/mmlwrjvCOxDCOFKuI0U3MM+SBy9cuHBZ22AvpE03Px4/voWvP",
  "x8F1DvRmhydIoHJJoomAwXONuHsjlnvXu0sAEe0jQXQ1U3O8wr0Ao8gNwR4gEri9",
  "BT0mlYTBV8iIwiF7wpnRQSUVS5bxZG9VW52MSnboI1A648/XU+oWrNI0zEzf1tBh",
  "m6055eUxMV/wx0ENcrWqyoFKJuG+Qa/Wx3GVgmPFAR6DNTF3hFVhIR41DKcparIt",
  "S8pwxem0QWDUQqm2sJ3279vTrML6ySTdiXLbYd1UncEAUAlpkRYNmrK0vw1AuA4K",
  "nk1MvFa7a/sM5p6aYyZvht1Yb2+1goHkGR+zH8UT4VEI0lpb+3w/Tx9b6PrZFZmV",
  "eO6klaIqMfpg6rSRCqqvyzaa5R/r2pi3uhJ9RFzAkL8gNMk6uOJLt27FH83oajVI",
  "/NjpXWO8HVARM+UDXgvmaSSpr3YDhSEaqBnolOww8UGMakSiNlW8u9IWzA8Sq0TM",
  "ZFSRAskBfHbyOurc0gV/Sqr2xILiMQU030u9ksCjEwGnE2ZZikTpN2pZQpiG9ZrW",
  "r/BREzCHf48lO5PmH7oUGUFppFch9qn5A0dqIRKxL1UboLHi1hAoR5wG29FQ4O0z",
  "qf/cxrKAtDWBh3c3wq+uZSpLPYmJy0OvLaeyTz+VVIea1jBux2/kvDTuXQ2xJjOQ",
  "4C2Osv703Cod9VEW1VkSwNqNAw2Dy5hmkwhDFZmPmpvQyTs32RIn5jk9a2Afb9zb",
  "DSM5bIqcRIWYCV25eBf7FhQZKpUQ4pWGOGKcu8msWVtkit4ibndr0IVsccCOBjOk",
  "Odtc87/T1SXMEG8mbzpyedUu2tK197G5ks0deFUQC4SjxSFcD/1a9RgTvOnwaQte",
  "QfPO9D7UgnXZegIA0vVv4l4VD/6rvhZRkuoFcPYGkaWUzO19xiPI8rwxskRmUS2R",
  "rGYVi8nICfteuCihqweKfIsOrlKaZwo5LPuesHEIpnxLMmGWFwlShQ7iMFR4iOF3",
  "If2r/xV+9/xYM+W7zW1V/hnvNKk3cfUBV/JgClM095eqIAnlVCFh+KZL0jpXFzsL",
  "rP8G9Udx6y12Dnmp7lHt54kCG7jHuusWB8O0q7YWYWtVREaqBgpEEAnZ1IIwX0/k",
  "w3n4ZPGvfsydjRh3VA6eNCufiG3kOfdwr4aFKZl9Q2x/ONm8ClVyKr3K6Vz0oFyR",
  "kt6UjkBokANlDgv11GCyQHIAQlRGcz4rNhZajaiA/qSzl2T7QmxkRgVdOsQ1Xrt8",
  "Fjn38+O/"
);

/// A key with a post-quantum signature, as a buyer would paste it:
/// for the same supporter as [KEY], with the same id, dates and
/// instance private key, the format version 2, and as its fourth
/// part the ML-DSA-65 signature of the test root.
pub const HYBRID_KEY: &str = concat!(
  hybrid_payload!(),
  ".",
  hybrid_payload_sig!(),
  ".",
  instance_private_key!(),
  ".",
  hybrid_payload_sig_post_quantum!()
);

/// The payload of [HYBRID_KEY] (its first part), base64url without
/// padding: the one of [KEY] with the format version 2.
pub const HYBRID_PAYLOAD: &str = hybrid_payload!();

/// The payload of [HYBRID_KEY], hex.
pub const HYBRID_PAYLOAD_HEX: &str = "a8617602616b48fe812c12f3ab4ce66169500190a3c27b6a7cc2b1f04a5d9e3c8f216161666b6f6d6f646f616e6941636d6520436f727061746c6f7267616e697a6174696f6e61736a323032352d30312d313561636a323032372d30392d3330";

/// The Ed25519 root signature of [HYBRID_KEY] (its second part),
/// over `P || I2 || F`.
pub const HYBRID_PAYLOAD_SIG: &str = hybrid_payload_sig!();

/// The ML-DSA-65 root signature of [HYBRID_KEY] (its fourth part),
/// over the same bytes.
pub const HYBRID_PAYLOAD_SIG_POST_QUANTUM: &str =
  hybrid_payload_sig_post_quantum!();

/// The ML-DSA-65 instance public key derived from the third part of
/// [HYBRID_KEY] (and of [KEY], which has the same): its 1952 raw
/// bytes, base64url without padding.
pub const INSTANCE_PUBLIC_KEY_POST_QUANTUM: &str = concat!(
  "D0RYVwhHLkZ_JE5Xf0jb1gewTSE0D0j2-XJz4l_LuAjKDCa-nvYo35Bj5zIBWohZ",
  "0i2SpLIyLIA-1B6j9qINn_jrT2KFNGYBvXpmIfJltO72GY8N1xAkN1IRMCZ3SLUs",
  "4eDNbhEbUmP4A550Z7gXOCyttfuvzeHpUfxy42fFjgssJl6aTo2tWlv4mFHTvYJ7",
  "Zjs7bpUnEIkHgGb0KxWFUOl3_eB5rj6I8emCcXg02diiuG2H7iDb94KrQe6Y5DOt",
  "j6U3YcLl6PYj6BU2JSztlNxnbvbciQzLqgYcP5rTIkUiTwpYObmv3mFM3zODy-q_",
  "ORlt5PFz9DEN-_HXicd85utwQFZ2crFPBir0Iyfi1jUzO_uhZD7SadAnEvN0go0t",
  "DHmlogWxoTLARKEUTq-fzXbf0-IM5QZx6hQ4LOSAn151uBvF_KX2VllyTmRHAP3L",
  "Qu7OdANq2j-1_Up8kvElngiu9meXYpSNiTMCyFBFTpImolgAAYYpSM1pmuEb2UMo",
  "e5o0k4kqTyosWMea1grc_8ibu_nwDKDJ1F60eMAL-XDIfC4kriSjquViGC9Tnfe5",
  "ubva2NR_HxxyQ2_0vPPm1THS4kWeqg_PbJdlFjuUANth0AubtL8u1-MvOTvzxWNo",
  "Dh_tDf7hQqa_WMEhu68TOj_CTihBvZGrWlSafuXH3ks7_xeFcA-LRqU37a7biM96",
  "jdefU25Vz3aveGwMg6-D4SW07TMP58WohbMP9gqnpSB0LxVH9Q91JRRb9Wnk6Ob1",
  "T6Bae1lHXmBczg32g_kbFB2EF84LeS0yBpIITykrvHEmgmGe7tOjOFYkoUAeTKye",
  "SWEIJrztg1_xnTPkx8UvAT2E2_N8lTZae-d7FyiQFlnhTTdvfaMp_wdEAAeVFVf5",
  "J2XnOxsdUFGUCeleE1ALPges7xaRuBEt6srGmFDl7Nol18QSitExCstmuQAssHNv",
  "5ItifvgnvwwpuM18gsHacqsLRR0a1oBYlP718zIwz8bgQxX9dFNI4pDez1MiXYlb",
  "H3QxRR-H9aDydTFll0jJ9ueTRnA3II6eh52LYXIT5UY2wcka3tDYX_OgHj5YNZjk",
  "HEZZ86BGxJsjRoezGIqXVEOntNWKyQfUbly399s7Efq3jDbRlazECaorczbcPg0I",
  "OM4ijCpw852jZQ8ZC-OA7nNna3niMqz9KDC28PDR7bQ3TNr-iN8Mwr4oAA-nZOlU",
  "roj938m3JU33wkLsTCVPOzov3FMCpWURcsBUl9F9nZM1OeCdV4U1ZTnAfkaPZGSl",
  "8XW56xFxE5bmpUodGfbhkrjKOpiDPIug1PhVKNdB0a6lHOdTzZJqA-V7Plq_2QEV",
  "0M0fg6l2oFOY35jtXZaNfwlRdTeT4QYCWsKEIMbOAPtsBCa7jzybJp8idLl6b54O",
  "4nEvfXzGOxvFbHF1ccKIh4MnhnqvvGVJuKWK3k2Yylz7CT1Uuz2WUe4oAlFQRWRT",
  "MFqvAQDpkXsbV3lqfh-ec3cdlKIu3rgTz6UzVwhfp4_jgi4nK2cbd7QVNJJmpmrA",
  "JbLjZT466l0V8iMIUT-BYoWcKm8R7Fjk2slh6t6CYmR3vflooCaZZa4Vaq9SV61A",
  "qrjYnckLbY0yre6fllFsm7J8jWPmPwgfz9b9S_2Z0UoPBka6QkRDpD5dFa-kjoZm",
  "5vt5xeb-WRu95U3Q2dEUSShcpFUKBPI7CQ3jqoAZ79tB1KmNQ-opjn85R4YvK9Ai",
  "BhJ785Z0JuGa0J5IgtqBLkH2hc1waqe1qj6oh0HxsIUQrX0fGX3WzfOKpK_Vm2KS",
  "NyB3K-heVZ3_IhClJvn6KJWt2HYA7NPVcsyFmEDWDd_BipeKfuuIvh14t2y61TZr",
  "C-TR7KXURBJEyw9UoeNWggmancC3hRQ40FY5G-AP23kBZamucwgDWgdVpyYbC-RL",
  "XCMxpkuJo7O-wGJ_PWHPAQQKlQVjvseiusmNgKvLIRVz0-fdD66bAeTI-9sNHA7h",
  "aKbm52QXkgeBVquWPemqpEhJGql8JlKHoB_D5IBK6U1OLzHjPLe9FUGCf_mGiXss",
  "juEn81ZyxN1VavlURm8-OjGWfCGOZLRkLmVxx8Dq5_RwI8A3QFAJnDJ9aY6eeDa3",
  "cB---H0YxEd9e6Qn0jbNy6DqwQ_RqQWZsMZeYhWpfxVjVKX50RG4d7-BBL37XZre",
  "nsJ93vwX7gRo6daEtnli_kdC_2lvxtvbjoIe3QnKmAMTcf-N04sRHvPlnv0z5zSh",
  "jOQomXN71g54Bg_JZlfm0HLQCPrhkzC6dZL6m3vTElIMDAG1Z-4TAUqabjwRMqNN",
  "hF7ge95zpSpBSsG9aLDn213zXhxTpy87NVUZxJmtmUY29jTrjei-GL2MtIyF7D9O",
  "YcgPktPLkoVFPXB93y5PQnUmqzvcdcws1PRYu5ZppQCyRLDtLIVUpH95P67I3HKo",
  "uk5ZeYCUnMZFv_SzdVR1ST5rmIHkSwGuCsSt1IEZHQZU7YOdKyOqTs_mi1w8iYgj",
  "chDd9MuHGSkdYz7dk0bpfsdJ9JqyjIxZQM6PLV9m-KMrIVjge7LHI3SQyt7oSJOD",
  "iPHfN3BMaTfvaqSHO2pe4He5Id9VJWomRUeL8DLAE3A"
);

/// The Ed25519 signature a `komodo` server answers [NONCE] with for
/// [HYBRID_KEY].
pub const HYBRID_NONCE_SIG: &str = "YJrxEpDlXBVNo4slnmokwb0GQSI1Wm9t193JBOnjWj7K9Zz6sDS_NO5k4kl_AqbVUabseyw66O2Xvq3PV9MmDg";

/// A signature of the ML-DSA-65 instance key of [HYBRID_KEY] over
/// the nonce message of [NONCE]. The signature is randomized: a
/// server answers with another every time, which verifies like this
/// one. Compare the other fields of an answer, and verify this one.
pub const HYBRID_NONCE_SIG_POST_QUANTUM: &str = concat!(
  "8pmg6BWKINgtekWkXhbpdiAI3QUGfGzCfU0Gestfu6Hu-wJF8toOMmS9Ibz-pwF0",
  "3z45rqmidEYwZSdb3xotDGzm67ikN6iq5HEjpxDrmTfTXifiq85X4VsJ8O3yha_U",
  "eFrevh8IoaEuhyonib1hpiWE8MX0hlqDLdFKPniN2AXKswfyhXkxyNRfPW744pG_",
  "giqjBP1UXIgxKyD7uyJHRQGG0mRqq5R_BFPDWjGBAn2w2wwNSNxKfnZ5rdAi37vr",
  "zM-IqOBNj1XhgrdCg9UIIawSt_LA49sRdbRcz2dGcEXpaJ5W2_cE82SBT3nbvlBP",
  "d55mt2qi3onnmKG18uqX590O4AXl6Pn-F1XdoQrYCGNoMD1vQWyApZCVdHTnye4I",
  "9-jFkIx27985vQYRiKcBwqljNk-m5rNjGzg6JSytp_OWwyCZkWTFVzgwT2P5Dqf_",
  "2jKrrDT_hTI19LXstgaDZ9fvByl80Q3TSEVyxKy9FZeUCCRK5XONEEZB_OpRjfwh",
  "bgU8x6rqUDmpNMUSXyJS4pqbGZoCglp6_eOiiVJaejzJF_WLGPMYG_cf719-6q8y",
  "UnpChvJC3f9MX3jyryaEhXN6d9MY-VLOy8Urkf8CtTEzEYPzmptzVeVc9brXPfhP",
  "pukGWvmo-mNEuFQwumKgrcnecliLw87UpV64-k7RiYRiAajru4VGatQf36I4NDDB",
  "SC_Se70XQpA9JHykMOFClT2SfkGr3AhRqwbRIaNrEDORWcpO7p4pDopl5kU9ZWov",
  "c90Zrzwzd9nX8VXnTdRI1t2A8pXxBMGud6KzURydeVJC6USnq3Zer4nPZn2eIPDr",
  "nE1VSMyYe_iaTBx7vCXjFOST37r_WZm75uXMO1izupHpjmUJmNAX7h4O_VvveBcr",
  "4YGRpEpqu99sIpMeMCqJIJJ9Qs1s7XFuFzwrp5sAf0hu9lHKBQYR2Zoi093R0pPI",
  "WSAyFnOFCncHHjKGvmmIcMfJL5JAjWjfUbOJ9XYzXUz7N_DjhvcEpq4hYGLSDafR",
  "WZgH34xbMx-U-CbQ2dte3rcm_saTAgU0TsV--eGUMwb_5P3rdU0apbTgmzSDF_wx",
  "vFnBVHfrFUpOZQd4x5U1tNEeYCP8XVPMDsJj6mMr7O9kj2zEAOkEuo-ITkx8ynph",
  "fask-D4cKWfy0EFIIlXRHpTvQXSrS9Qm4kmB9RVndIDocx47bNgCKxxciKBModDg",
  "b2d8oJpSEJreKr0T4pnTG173Je9eooDTJmxCOpAsNIfcR4NDAdAIKtVFoKJ4_eCV",
  "4RvW9j0F6gk_iRb0WT2zpG9OaZ6QA0CIpk7URZ5qzT_l4HMUpeUtWlvXB8R_NaK8",
  "IH9hzxSpLWZgbgTIC6t3A2PV9VjBO5bBncWL0pZzSfB5agTdPfjfW3Up5nZ9hHmF",
  "AYHnrG_6-Ka28eGjdwKX7oT_wNTX4BFyvVHVCcdzFxWa0qoKQkZmt8XZZ7EP48me",
  "b-qt_t7DmgrrZetV2ZVbxTxov3JIXUPZmY0jnSUGMhCeBx0ipS3r4-NqDan2rPeF",
  "qkTCF9UqIfOjlT2EABLkd1G4BeGElhNsdUMclpAbVgWhBq-3CppyO4AXFtPa9iFl",
  "II-aehet_Ektdo7gwsTWUXq6Z3Wz6boo1WlbYfGErGUIBbsGIFrmYKlZ30_A1upg",
  "HXinfPbTZLnHOl48h7gdXYKxnMhvEFPDgbX8iH5TQH_ta-BZKI-EiTzwXrm4ZArd",
  "VECnTCfSc214azPdA5stoHZ3j9rYE7jnN3IGwAFmXXpA9sgpFSEAqaq4zU64Y1SM",
  "hGjZzP4lzJG8MReCE_kXcE22nd-ks1hwp62wSeKKBaKgUHsmGa_kfXZuycumK-pr",
  "xgD9VZI1RJpzaGcNVR9s2_tiADegrdyTUxjbB-YsrhoN3TnsaTScfEUXOu3J9ggp",
  "LhSYnGFCl96jidvJez0hS0WN0gbJJH2kRrmqKketjonmvO4br-cZ5mtYcMEE8qXv",
  "y0sGHtyyPACbukjnRBZYZaxwzCkGa91GDJhg_LFI-e-8vPqTAEKUeqNU_EwAhyLG",
  "dHuHRV7rVPxQB8UtmqWN-9if_IDm8Lg9m2XFP56c1cwgcgkcoW7ARSm5pJvjxtcY",
  "YcEMyLiH16BRaKg8alWwXRG0N4TeEgSMkOr8cAZABtpRFuuzK9p06z2R0tJfqTB6",
  "70CvquFksLP0fSVdNtZfrTRgFa7HP27gxwvD4JW83FOaZY9kCGpzjClTqaeOZ9E_",
  "Qi9sClYUSZGLQH9JDrXzH-BAbkOCf6wSKxRY_6pfmsiYhZrU7e5zJ-KjXHG4FZwm",
  "hhBYhJZ9v-7wF3oZj0GyaFvP4dWDeXo8kY6LgElV2Dwv3fKmnXtbiD2kRHGzq_kd",
  "VN6ucbsDy1d08lGXmV-_ILrJKU7LF-oGZdVnBWn-fCnJjgB4H0xHKlk8Htm1-WKS",
  "6GzSBTj6ZNuCkfM1dWsfbkrW9ACaamydmMQf4M-tyDRfkBDirXOXhPG4Y-IhrJ5n",
  "m0Mjbm5Bs1h9mUpiT6LVOgKPkMTvccOzyjFD8gywkfJGzd5rNmDCQaqFy41kD64z",
  "igjgqouaBLhQX9Kzkea-BmYKyi6HenMHmRn0OZ30hmZ4MO0bb48y7hVP1dNYq8Sg",
  "hSJhIFCsBDtjCLe5vEkglCTZ7ajb0fARbd13vuQSSyS74lU-4Ublv0FxPZQyWawo",
  "HqviUT0ImuZzOxXWanefWoP238wnsG8fVrSac7_6-KbLX3nqxxOwlJwd0uhzV1V5",
  "lDzhQTFDddvRiLmjkVoP0DIW1xIwQyY-rjSHGuD_Sg7EpHCQwMMZhbMeobaQ9SNV",
  "KaRrLLA37o0Z-nbscOc_Z3VaKd1w1YzL39C-yao7DBynny3JD5G7VPDEqy4fDa5t",
  "-SF6cSXhH4IENSCVOOcMb6E56HQN96w9WkGPZbGHXJqRYKT06HK1pdDr-tOOTKOY",
  "5Fjc5O4RZOSDDKXBPS8xM41X_eu7qk4lPKkhYewfr2sc5xA2mpnP0psmWWNCRvEe",
  "tcxEkOK-i4tH4JY2ojDbtKT05HDER9KWyt1OxOWswTazopz9ZsjH4fa79q5HdoBK",
  "v4z1y5aIjukklPQFTDrseGxg_2hWaLg9HcpcASFnC63UYwVzCG2CONbWmYEb02xX",
  "JCtgaFQ1vOaNM1cTBcpXC1jnggYr0X0neBNkE3ZT401EKm7A0spwyxk7dgooGoPx",
  "6AFABLGN640cqvICKLWsa76KI3G999ZlhFuLAkzFNFIFWXbigfm0RAflpwQjuXTq",
  "7ueQAkyt46T3-3RQPc9F3GwX8OzE8jIExB_u_K2ZJ7OT_1_6wAgIQcn2O41WbSkg",
  "7yr-lweTfJpfmc2-wSElTtdi5puy1N9tad_7VcAPaafVsv8W3jogs9-Ik0oAvE1O",
  "z7QjVuBwQQ2pNi7rK1cA4H66TMf12P0SaU8hMRPn5m5Qp6Kfps0x2NVrvHZWIlCJ",
  "cvOyxJpIfP2hb9B3945dLP3wz3-hlEDsObMeQkzt2fqgx5nqSvzzkYj3Zedk6e5H",
  "vvlbbr1vUtn35bB97VBWC2WpopBC-GnQixPmmslnXx50iqYXIA8pqYQqUb4mJh-Y",
  "21NbfIUhFodUgw0DwAgJIaytb4zFFVT1WW7WYLO36QTp2at9VeEIteOPKYBIY-9N",
  "TrETXyZ5bOD3oYW7ctF1GNAitk_Pq7l3U4cpJCtEo58iRbbFxd_-LZ3TLVQp8v6c",
  "K9CcBqelWgW3THSgb87R9TJWsUHQuAhlVk4gwuEHcXni3Wpinvt0qYP5CTQFtoLt",
  "qrRVbWgzeruuEjyxHz_kamN4fkEGxcteVZFRACxcqGT49EJh5_EKa8JevKOB0GOQ",
  "YfyPNzz85QNxdvqwIP3HRVpQ7t9qky3Efa_NCFLDp2cSWwL6xYaa54w2TW0fXIB7",
  "6M1GrXeztnJw6Jv81kBmYo5eCtHHMOXerobHSKdPC9MUwxr71z0n1i-1c2EBUu-w",
  "oM_9nOVnXpLyonaHrWn10rgOczBojxj-yhhPcuen_gJQmgty-yVFNI2szvBN8MTX",
  "sDRTScEG5YJh4E_9r-SifGT-8ATOYPxUuMX1UtLXOICxAFH_3JNVrhL1LZ79NUW-",
  "ukCE6CB2erSoclv9OUGhVrXjJKIV7E9le_rGA1vcgmDMBEqxVd4KGPwIjRRM38xP",
  "4ERSFo-sSBxvYofUUnUJPz7vd9d-hy5Iu4WPrI9D58dZA3KJl3fji5iDg0z8nJ7k",
  "oyefXqY7LyxYfGRgfY0LE9EXTYLNkJpIRS0HJOU28BZuLPNofKVvyue0ZhEKjKgD",
  "Btzwm39FG4NTNEwW2bNpG4nICiaY45C1v7LWKQhg_L0XGTBepbjr-P0AWvn9YT5j",
  "ba20ztzy9f9JUF9hldDbFyGj7AAAAAAAAAAAAAAAAAAAAAAAAAAACQ0OGB8j"
);

/// What a correct `komodo` server answers `GetSupporterKey` with for
/// [NONCE] and [HYBRID_KEY], up to `nonce_sig_post_quantum`, which
/// is one of the signatures it could answer with
/// ([HYBRID_NONCE_SIG_POST_QUANTUM]).
pub fn hybrid_response() -> SignedSupporterKey {
  SignedSupporterKey {
    payload: HYBRID_PAYLOAD.to_string(),
    payload_sig: HYBRID_PAYLOAD_SIG.to_string(),
    instance_public_key: INSTANCE_PUBLIC_KEY.to_string(),
    nonce_sig: HYBRID_NONCE_SIG.to_string(),
    payload_sig_post_quantum: Some(
      HYBRID_PAYLOAD_SIG_POST_QUANTUM.to_string(),
    ),
    instance_public_key_post_quantum: Some(
      INSTANCE_PUBLIC_KEY_POST_QUANTUM.to_string(),
    ),
    nonce_sig_post_quantum: Some(
      HYBRID_NONCE_SIG_POST_QUANTUM.to_string(),
    ),
  }
}

/// Whether `response` is what a correct `komodo` server answers
/// `GetSupporterKey` with for [NONCE] and [HYBRID_KEY]: every field
/// of [hybrid_response] but `nonce_sig_post_quantum`, which is
/// another signature in every answer and is verified here, under
/// [INSTANCE_PUBLIC_KEY_POST_QUANTUM] and for [NONCE]. What a test
/// compares an answer for [HYBRID_KEY] with, where it compares one
/// for [KEY] with [response].
pub fn is_hybrid_response(response: &SignedSupporterKey) -> bool {
  let expected = hybrid_response();
  let same_but_the_signature = SignedSupporterKey {
    nonce_sig_post_quantum: expected.nonce_sig_post_quantum.clone(),
    ..response.clone()
  } == expected;
  if !same_but_the_signature {
    return false;
  }
  let decode =
    |text: &str| BASE64URL_NOPAD.decode(text.as_bytes()).ok();
  let Some(signature) =
    response.nonce_sig_post_quantum.as_deref().and_then(decode)
  else {
    return false;
  };
  let Some(instance_key) = decode(INSTANCE_PUBLIC_KEY_POST_QUANTUM)
    .and_then(|raw| PqPublicKey::from_raw_bytes(&raw).ok())
  else {
    return false;
  };
  let (Some(payload), Ok(nonce)) =
    (decode(HYBRID_PAYLOAD), crate::decode_nonce(NONCE))
  else {
    return false;
  };
  instance_key
    .verify(&crate::nonce_message(APP, &nonce, &payload), &signature)
    .is_ok()
}

/// The seed of the private key of [ROOT]: 32 bytes of `0x07`. It is
/// why no release trusts the test root: anyone can sign with it.
pub(crate) const ROOT_SEED: [u8; 32] = [7; 32];

/// A CBOR text string of less than 256 bytes.
fn cbor_text(out: &mut Vec<u8>, text: &str) {
  let len = u8::try_from(text.len())
    .expect("fixture::mint takes texts of less than 256 bytes");
  if len < 24 {
    out.push(0x60 + len);
  } else {
    out.extend_from_slice(&[0x78, len]);
  }
  out.extend_from_slice(text.as_bytes());
}

/// A CBOR byte string of less than 24 bytes.
fn cbor_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
  debug_assert!(bytes.len() < 24);
  out.push(0x40 + bytes.len() as u8);
  out.extend_from_slice(bytes);
}

/// The payload and the instance private key of a minted key, made
/// from what the key is for.
fn minted(
  version: u8,
  app: &str,
  name: &str,
  tier: Tier,
) -> (Vec<u8>, [u8; 32]) {
  debug_assert!(version < 24);
  let digest = sha2::Sha256::digest(
    format!("mogh_supporter fixture\n{app}\n{name}\n{tier}")
      .as_bytes(),
  );
  let id = &digest[..16];
  let instance_seed: [u8; 32] = sha2::Sha256::digest(digest).into();

  let mut payload = vec![0xa8];
  cbor_text(&mut payload, "v");
  payload.push(version);
  cbor_text(&mut payload, "k");
  cbor_bytes(
    &mut payload,
    &data_encoding::HEXLOWER
      .decode(ROOT_KEY_ID.as_bytes())
      .expect("the id of the test root is hex"),
  );
  cbor_text(&mut payload, "i");
  cbor_bytes(&mut payload, id);
  for (key, value) in [
    ("a", app),
    ("n", name),
    ("t", tier.as_str()),
    ("s", SINCE),
    ("c", COVERS),
  ] {
    cbor_text(&mut payload, key);
    cbor_text(&mut payload, value);
  }
  (payload, instance_seed)
}

/// Mints a supporter key under the test root [ROOT], as a buyer would
/// paste it: for a test which needs another app, name or tier than
/// [KEY] has. It is supporter since [SINCE] and covers the releases
/// up to [COVERS], like [KEY]. The same input mints the same key.
///
/// It verifies only where [ROOT] is trusted, which a test does and a
/// release never (`check_root_keys` refuses it).
pub fn mint(app: &str, name: &str, tier: Tier) -> String {
  let (payload, instance_seed) =
    minted(crate::FORMAT_VERSION as u8, app, name, tier);
  let instance_public_key =
    SigningKey::from_bytes(&instance_seed).verifying_key();

  // The root signs `P || I2`.
  let signed = crate::root_message(
    &payload,
    instance_public_key.as_bytes(),
    None,
  );
  let signature = SigningKey::from_bytes(&ROOT_SEED).sign(&signed);
  format!(
    "{}.{}.{}",
    BASE64URL_NOPAD.encode(&payload),
    BASE64URL_NOPAD.encode(&signature.to_bytes()),
    BASE64URL_NOPAD.encode(&instance_seed)
  )
}

/// Mints a supporter key with a post-quantum signature under the
/// test root, as [mint] does one without: the same id, instance key
/// and dates for the same input, the format version 2 and the fourth
/// part. The post-quantum signature is randomized, so the same input
/// mints another key string every time, and each verifies.
///
/// It verifies where [HYBRID_ROOT] is trusted, and, by its Ed25519
/// signature alone, where [ROOT] is.
pub fn mint_hybrid(app: &str, name: &str, tier: Tier) -> String {
  let (payload, instance_seed) =
    minted(crate::HYBRID_FORMAT_VERSION as u8, app, name, tier);
  crate::issue_key(&ROOT_SEED, &payload, &instance_seed)
    .expect("the ML-DSA-65 implementation signs")
    .to_string()
}
