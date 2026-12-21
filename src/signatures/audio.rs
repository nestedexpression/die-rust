//! Audited dead-branch specialization for the stock audio rule, not a second
//! detector. All original JS tests, their side effects and any possible match
//! bodies still run. A mismatch in the group OR expanded source hash always
//! takes the complete interpreter path.
use super::SignatureOptions;
use memchr::memchr_iter;

const DIGEST: &str = "3488c00ca9dcac8b426eed38647a9f97dc478ee773c8a606e740e3de57092738";
const LEN: usize = 637_885;

#[derive(Clone, Copy)]
enum Guard {
    // All byte guards are the first fixed octet of a literal X.c(pattern, at)
    // at a constant offset. They are necessary conditions only, not matches.
    Byte(usize, u8),
    Small(usize),
    Quiet,
    Shallow,
}
use Guard::{Byte, Quiet, Shallow, Small};

impl Guard {
    fn unreachable(self, data: &[u8], opts: &SignatureOptions) -> bool {
        match self {
            Byte(at, byte) => data.get(at) != Some(&byte),
            Small(min) => data.len() < min,
            Quiet => !opts.verbose,
            Shallow => !opts.deep,
        }
    }
}

pub(super) fn prune(src: &str, data: &[u8], opts: &SignatureOptions) -> Option<String> {
    if src.len() != LEN || crate::analysis::sha256(src.as_bytes()) != DIGEST {
        return None;
    }
    let mut previous = 0;
    let mut out = String::with_capacity(src.len());
    for &(begin, end, guard) in SPANS {
        if guard.unreachable(data, opts) {
            let removed = src.get(begin..end)?;
            out.push_str(src.get(previous..begin)?);
            // Preserve automatic semicolon insertion and error line numbers.
            out.extend(std::iter::repeat_n(
                '\n',
                memchr_iter(b'\n', removed.as_bytes()).count(),
            ));
            previous = end;
        }
    }
    out.push_str(src.get(previous..)?);
    Some(out)
}

// UTF-8 byte intervals in the audited, include-expanded source, not on-disk
// line numbers. Derived by walking the ECMAScript AST of detect(). For each
// if-consequent, only descend through a conjunction to prove false, or through
// a disjunction after negation. Discard block interiors only (no var or
// function declarations), never their guard or braces. Named ranges are the
// remaining body of a helper whose *first* statement is an unconditional
// return of false/undefined under the guard, with no referenced local declared
// in the tail. Calls still execute that first statement. The same guard can
// then prove a caller's consequent dead. Keep only the outermost disjoint
// intervals >= 256 characters. X and these methods are never reassigned by the
// audited pack. Re-audit, rather than updating the hash, if sources change.
#[rustfmt::skip]
const SPANS: &[(usize,usize,Guard)] = &[
    (35607, 36193, Byte(0, 91)), // L613
    (36262, 36609, Byte(0, 95)), // L633
    (36684, 37140, Byte(0, 95)), // L642
    (37546, 37874, Byte(26, 69)), // L653
    (38737, 40736, Byte(0, 65)), // L684
    (40789, 41699, Byte(0, 65)), // L723
    (41769, 42510, Byte(0, 65)), // L741
    (42954, 43612, Quiet), // L765
    (46733, 50459, Byte(0, 65)), // L845
    (50900, 51864, Quiet), // L941
    (52462, 54229, Byte(0, 8)), // L982
    (54663, 55383, Byte(0, 70)), // L1026
    (59436, 59824, Byte(0, 0)), // L1154
    (59909, 61770, Small(9)), // L1169
    (61900, 62309, Small(385)), // L1221
    (62667, 64149, Byte(0, 66)), // L1237
    (64486, 64910, Byte(0, 70)), // L1285
    (64952, 65321, Byte(34, 78)), // L1298
    (65488, 66179, Byte(0, 67)), // L1313
    (66348, 66663, Byte(0, 60)), // L1329
    (66697, 67548, Byte(0, 67)), // L1336
    (67683, 68009, Byte(0, 0)), // L1353
    (68201, 68763, Byte(0, 0)), // L1371
    (70808, 72696, Byte(0, 68)), // L1436
    (72936, 73999, Byte(0, 68)), // L1484
    (74142, 75264, Byte(0, 0)), // L1512
    (78997, 80466, Byte(0, 46)), // L1644
    (80685, 81507, Byte(0, 32)), // L1680
    (82931, 83607, Byte(0, 82)), // L1722
    (83891, 84428, Byte(0, 68)), // L1751
    (84472, 84827, Byte(0, 68)), // L1767
    (85414, 85742, Byte(0, 68)), // L1800
    (86038, 86349, Byte(0, 83)), // L1823
    (87284, 88472, Byte(0, 70)), // L1847
    (88552, 89459, Byte(0, 69)), // L1869
    (89499, 89987, Byte(0, 69)), // L1888
    (97041, 98376, Byte(0, 70)), // L2047
    (98429, 98827, Byte(0, 70)), // L2070
    (98880, 99465, Byte(0, 70)), // L2078
    (99677, 100610, Byte(0, 83)), // L2092
    (100822, 102084, Byte(0, 70)), // L2109
    (102164, 102596, Byte(0, 70)), // L2134
    (102880, 103151, Byte(0, 74)), // L2155
    (103464, 103860, Byte(0, 0)), // L2170
    (103926, 105059, Byte(0, 70)), // L2183
    (105426, 106430, Byte(0, 70)), // L2214
    (106715, 107000, Byte(0, 70)), // L2241
    (107035, 120699, Byte(0, 45)), // L2252
    (121532, 121813, Small(113)), // L2557
    (122073, 123641, Byte(0, 71)), // L2571
    (123679, 124073, Byte(0, 71)), // L2604
    (124114, 124383, Byte(34, 78)), // L2618
    (128564, 128846, Byte(34, 78)), // L2713
    (130741, 131026, Byte(0, 73)), // L2767
    (131491, 131768, Byte(34, 78)), // L2785
    (131924, 132862, Byte(0, 43)), // L2797
    (134702, 138070, Byte(0, 99)), // L2859
    (139339, 140108, Small(57)), // L2977
    (140242, 141221, Byte(364, 115)), // L2995
    (141468, 143178, Byte(0, 77)), // L3024
    (143255, 144748, Byte(0, 77)), // L3062
    (144847, 145687, Byte(0, 77)), // L3096
    (145863, 146552, Byte(0, 77)), // L3125
    (146623, 146960, Byte(0, 68)), // L3139
    (151245, 152870, Byte(0, 77)), // L3247
    (152938, 153216, Byte(0, 70)), // L3296
    (153618, 153878, Byte(1080, 82)), // L3319
    (153933, 154461, Byte(0, 8)), // L3330
    (155179, 155884, Byte(0, 77)), // L3363
    (156178, 156906, Byte(0, 77)), // L3392
    (160191, 160780, Quiet), // L3499
    (160837, 161156, Byte(0, 77)), // L3512
    (161853, 162166, Small(16391)), // L3542
    (162297, 162733, Byte(0, 77)), // L3554
    (166829, 167389, Quiet), // L3680
    (167413, 167919, Quiet), // L3699
    (168118, 168921, Byte(0, 79)), // L3717
    (168993, 169861, Byte(0, 79)), // L3735
    (169931, 170350, Small(114)), // L3756
    (170452, 171703, Byte(0, 79)), // L3769
    (171739, 172161, Byte(0, 79)), // L3805
    (172265, 172705, Byte(0, 0)), // L3816
    (172866, 174003, Byte(0, 80)), // L3829
    (174220, 175793, Byte(0, 80)), // L3857
    (175913, 176195, Byte(0, 80)), // L3891
    (176744, 177649, Byte(0, 80)), // L3915
    (177678, 180091, Byte(0, 80)), // L3943
    (180263, 180662, Byte(0, 69)), // L4005
    (191153, 192095, Byte(44, 80)), // L4293
    (192137, 195399, Byte(0, 82)), // L4311
    (195448, 196974, Byte(0, 82)), // L4391
    (197041, 198539, Byte(0, 82)), // L4436
    (198586, 198956, Byte(0, 80)), // L4477
    (200817, 201111, Byte(34, 78)), // L4531
    (201346, 201835, Byte(0, 82)), // L4547
    (202320, 202770, Byte(12, 0)), // L4569
    (202907, 203598, Byte(12, 0)), // L4583
    (204160, 207059, Small(33)), // L4611
    (207158, 208246, Byte(0, 83)), // L4675
    (208349, 209465, Byte(0, 83)), // L4703
    (212935, 213445, Byte(0, 60)), // L4809
    (213627, 214100, Byte(0, 83)), // L4826
    (214279, 215193, Byte(0, 83)), // L4840
    (215284, 216449, Byte(12, 83)), // L4863
    (217966, 218427, Quiet), // L4922
    (218461, 218927, Byte(0, 79)), // L4936
    (220199, 220457, Quiet), // L4981
    (220686, 222235, Byte(0, 83)), // L4995
    (225863, 226255, Quiet), // L5135
    (226434, 227033, Byte(128, 83)), // L5146
    (227075, 227385, Byte(34, 78)), // L5160
    (229099, 229451, Byte(0, 90)), // L5211
    (229856, 231049, Byte(0, 83)), // L5232
    (231079, 234679, Byte(0, 83)), // L5269
    (234729, 235183, Byte(0, 83)), // L5349
    (235227, 235545, Byte(0, 83)), // L5367
    (238307, 238677, Byte(0, 84)), // L5458
    (238711, 241131, Byte(0, 84)), // L5472
    (241390, 243067, Small(902)), // L5515
    (243430, 243853, Small(12288)), // L5556
    (243986, 245472, Byte(0, 83)), // L5571
    (245602, 247582, Small(308)), // L5615
    (247648, 250340, Byte(0, 86)), // L5659
    (250517, 256111, Byte(0, 86)), // L5716
    (256275, 256970, Small(2243)), // L5828
    (257659, 259698, Quiet), // L5864
    (261177, 261896, Byte(38, 70)), // L5943
    (273924, 274433, Byte(0, 89)), // L6223
    (274782, 275219, Byte(0, 90)), // L6252 isAYAmadeus
    (275255, 275591, Byte(0, 90)), // L6260
    (275722, 276190, Byte(0, 90)), // L6272 isAYEmul
    (276223, 276548, Byte(0, 90)), // L6282
    (276614, 277777, Byte(0, 67)), // L6294 isBobsAdlib
    (278016, 279226, Byte(0, 67)), // L6328 isCMF
    (279256, 279808, Byte(0, 67)), // L6346
    (280152, 280495, Small(90)), // L6365 isDSym
    (280998, 281536, Byte(0, 68)), // L6387 isDigitalFM
    (281572, 281996, Byte(0, 68)), // L6399
    (282132, 283648, Byte(0, 68)), // L6413 isDRO
    (283678, 283952, Byte(0, 68)), // L6450
    (284038, 285985, Small(2303)), // L6462 isFunktracker
    (286780, 287765, Byte(0, 80)), // L6519 isPreTracker
    (287802, 288369, Byte(0, 80)), // L6543
    (291691, 292839, Byte(0, 70)), // L6635 isProtrackerIFF
    (292879, 293257, Byte(0, 70)), // L6659
    (293598, 298955, Byte(44, 83)), // L6676 isS3M
    (298985, 299604, Byte(44, 83)), // L6789
    (300183, 300856, Byte(0, 83)), // L6819 isProtoTracker
    (300895, 301182, Byte(0, 83)), // L6839
    (301327, 303984, Byte(0, 43)), // L6852 isBeaverSweeper
    (304024, 304424, Byte(0, 43)), // L6923
    (304631, 305187, Byte(0, 109)), // L6935 isAnders0land
    (305225, 305530, Byte(0, 109)), // L6952
    (308213, 308691, Quiet), // L7036
    (308847, 310982, Small(40)), // L7050 isD00nohdr
    (311035, 311327, Shallow), // L7085
    (311548, 318099, Small(1084)), // L7103 isProtrackerMOD
    (318139, 318589, Small(1084)), // L7243
    (318881, 319907, Byte(952, 75)), // L7260 isKRIS
    (319938, 320294, Byte(952, 75)), // L7287
    (321642, 322291, Byte(0, 77)), // L7334 isMVXModule
    (325794, 326168, Quiet), // L7434
    (326350, 328726, Byte(0, 77)), // L7447 isOctaMedMMD
    (328763, 329171, Byte(0, 77)), // L7504
    (329378, 330708, Small(30)), // L7521 isAHX
    (330738, 331627, Small(30)), // L7574
    (331764, 332913, Small(960)), // L7601 isPha
    (336906, 337238, Quiet), // L7729
    (362590, 363462, Quiet), // L8280
    (365393, 366209, Byte(0, 0)), // L8348 isRHST
    (366588, 367359, Small(9)), // L8382 isASC1
    (367390, 367908, Small(9)), // L8399
    (368040, 368794, Small(8)), // L8416 isASC0
    (368825, 369269, Small(8)), // L8433
    (369404, 370308, Small(296)), // L8449 isGlobalTracker
    (370348, 370710, Small(296)), // L8465
    (370905, 371802, Small(512)), // L8480 isBPSoundMon
    (371857, 372247, Shallow), // L8502
    (372457, 373110, Small(192)), // L8517 isFuchs
    (373550, 375419, Small(444)), // L8546 isGMC
    (375449, 375789, Small(444)), // L8600
    (375990, 377502, Small(377)), // L8614 isMoonBlaster1
    (377541, 378119, Small(377)), // L8645
    (378424, 379334, Small(102)), // L8667 isProTracker1_c
    (379876, 381083, Small(132)), // L8706 isProTracker2
    (381121, 381518, Small(132)), // L8728
    (387677, 388427, Quiet), // L8824
    (390624, 391635, Small(215)), // L8884 isFTC
    (391664, 392024, Small(215)), // L8900
    (394719, 396008, Small(17)), // L8966 isSQTracker
    (396377, 398521, Small(6)), // L9011 isSTC
    (398569, 399372, Shallow), // L9063
    (399496, 400832, Small(8)), // L9087 isST3
    (400880, 401353, Shallow), // L9125
    (403707, 404132, Shallow), // L9188
    (404306, 405331, Small(90)), // L9203 isSidMon2
    (405365, 405682, Small(90)), // L9231
    (405834, 406836, Small(17)), // L9245 isDigiIllu
    (406871, 407170, Small(17)), // L9267
    (407327, 409081, Byte(60, 73)), // L9279 isImagoOrpheus
    (409120, 409590, Byte(60, 73)), // L9317
    (410070, 412769, Small(37)), // L9337 isPMD
    (412800, 414241, Small(37)), // L9398
    (415780, 417039, Byte(0, 96)), // L9473 isRobHubbardRH
    (422653, 426037, Byte(0, 96)), // L9689 isBenDaglish
    (426513, 427158, Byte(0, 66)), // L9850 isAndrewParton
    (430505, 430895, Byte(0, 73)), // L9978 isCinemaware
    (431339, 433528, Small(3000)), // L10006 isCustomMade
    (433567, 433889, Small(3000)), // L10069
    (436200, 437786, Small(2501)), // L10157 isDesire
    (437837, 438145, Shallow), // L10204
    (438401, 443129, Small(2048)), // L10219 isDavidWhittaker
    (443188, 443535, Shallow), // L10350
    (443789, 445098, Byte(0, 19)), // L10364 isFashionTracker
    (445666, 446590, Byte(0, 70)), // L10419
    (449280, 449594, Shallow), // L10532
    (450513, 450878, Byte(0, 72)), // L10565
    (452986, 453327, Shallow), // L10625
    (454709, 455044, Shallow), // L10673
    (455209, 455848, Byte(0, 67)), // L10689 isJHCoSo
    (459923, 460238, Quiet), // L10829
    (460367, 461217, Small(1339)), // L10843 isEMS
    (461598, 462059, Small(1280)), // L10876 isDZ
    (462393, 463230, Byte(4, 65)), // L10902 isMkII
    (463247, 463530, Byte(4, 65)), // L10920
    (467700, 468195, Quiet), // L11036
    (476837, 477802, Byte(0, 0)), // L11248 isKrisHatlelid
    (478152, 478747, Small(1537)), // L11278 isKefrensSoundMachine
    (478793, 479087, Small(1537)), // L11300
    (481328, 481605, Shallow), // L11361
    (481752, 483290, Small(2978)), // L11371 isComposerC67
    (483328, 483622, Small(2978)), // L11405
    (484372, 484638, Byte(0, 47)), // L11437
    (484925, 485507, Byte(0, 96)), // L11448
    (496370, 497392, Byte(0, 98)), // L11742 isBuzzic2
    (497426, 497912, Byte(0, 98)), // L11766
    (497976, 498283, Byte(0, 0)), // L11779 isInfogramesRH2
    (498669, 499192, Byte(0, 96)), // L11798 isSpecialFX
    (499530, 501894, Small(2300)), // L11820 isSpecialFXST
    (501932, 502211, Small(2300)), // L11879
    (503973, 505261, Byte(0, 0)), // L11938 isPaulShields
    (505759, 506904, Byte(182, 84)), // L11972 isROL
    (506934, 507352, Byte(182, 84)), // L12000
    (507698, 508198, Small(428)), // L12020
    (508490, 510748, Byte(0, 96)), // L12039 isSoundMaster
    (510786, 511074, Byte(0, 96)), // L12100
    (511267, 511719, Small(1728)), // L12113 isTomyTracker
    (514260, 514669, Shallow), // L12186
    (518252, 519265, Small(1024)), // L12290 isQuartetPSG
    (521077, 521389, Byte(0, 78)), // L12347
    (523545, 523835, Quiet), // L12390
    (524077, 525859, Small(1700)), // L12404 isJT
    (526406, 526803, Small(307)), // L12448 isTCBTracker
    (528525, 528804, Quiet), // L12489
    (528949, 531676, Small(44712)), // L12498 isBuzzic10
    (532092, 534549, Small(45224)), // L12554 isBuzzic11
    (543168, 543450, Quiet), // L12772
    (546907, 548352, Byte(0, 65)), // L12850 isDSMIAMF
    (548386, 548806, Byte(0, 65)), // L12880
    (549026, 550681, Byte(0, 83)), // L12895 isSAdT
    (550712, 551180, Byte(0, 83)), // L12927
    (551364, 557075, Small(512)), // L12942 isTFMX
    (557106, 557855, Small(512)), // L13048
    (559588, 562211, Small(7)), // L13102 isThePlayer56X
    (562250, 562652, Small(7)), // L13166
    (562750, 563769, Small(6800)), // L13180 isThomasHermann
    (563809, 564105, Small(6800)), // L13198
    (564444, 566577, Small(26243)), // L13213 isJaytrax
    (566611, 567210, Small(26243)), // L13248
    (573029, 577563, Small(100)), // L13391 isMSXBGM
    (577596, 577863, Small(100)), // L13484
    (578169, 579424, Small(1852)), // L13496 isImagesMusicSystem
    (579468, 579961, Small(1852)), // L13531
    (580203, 587414, Small(555)), // L13547 isSoundtrackerMOD
    (587456, 587961, Small(555)), // L13681
    (589890, 591301, Small(136)), // L13742 isLDS
    (596022, 598728, Byte(0, 174)), // L13854 isPollyTracker
    (598767, 599078, Byte(0, 174)), // L13906
    (599321, 599809, Small(27)), // L13919 isSidMUS
    (600257, 602156, Small(421)), // L13942 isUltima6M
    (603729, 605576, Small(17408)), // L14018 isSQDigitalTracker
    (605949, 606718, Byte(12, 0)), // L14066 isSAS
    (607337, 608374, Small(382)), // L14097 isMFP
    (608404, 608744, Small(382)), // L14116
    (608946, 612624, Small(720)), // L14130 isADL
    (613019, 615042, Small(52)), // L14232 isFLS
    (618218, 618966, Quiet), // L14358
    (627627, 627886, Shallow), // L14564
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signatures::{Host, context_from_image, expand, group_image, source};
    use boa_engine::Source;
    use std::{collections::HashSet, path::Path, sync::Arc};

    #[test]
    fn guard_edges_and_lookup_modes() {
        let options = SignatureOptions::default();
        assert!(Byte(1, 2).unreachable(&[2], &options));
        assert!(!Byte(1, 2).unreachable(&[1, 2], &options));
        assert!(Small(3).unreachable(&[1, 2], &options));
        assert!(!Small(2).unreachable(&[1, 2], &options));
        assert!(Quiet.unreachable(&[], &options) && Shallow.unreachable(&[], &options));
        let full = SignatureOptions {
            verbose: true,
            deep: true,
            ..Default::default()
        };
        assert!(!Quiet.unreachable(&[], &full) && !Shallow.unreachable(&[], &full));
        assert!(
            SPANS
                .windows(2)
                .all(|p| p[0].0 < p[0].1 && p[0].1 <= p[1].0)
        );
        assert!(SPANS.last().unwrap().1 <= LEN);
    }

    #[test]
    #[ignore = "audits stock rule specialization against the complete unmodified JS interpreter"]
    fn complete_and_pruned_agree() {
        std::thread::Builder::new()
            .stack_size(32 * 1024 * 1024)
            .spawn(|| {
                let db = Path::new(env!("CARGO_MANIFEST_DIR")).join("db");
                let mut seen = HashSet::new();
                for p in ["_init", "Binary/_init"] {
                    expand(&db, &source(&db.join(p)).unwrap(), &mut seen, 0).unwrap();
                }
                let full = expand(
                    &db,
                    &source(&db.join("Binary/audio.1.sg")).unwrap(),
                    &mut seen,
                    0,
                )
                .unwrap();
                let edited = full.replacen("Detect", "detect", 1);
                assert_eq!(edited.len(), full.len());
                assert!(prune(&edited, b"", &SignatureOptions::default()).is_none());
                let mut matched = false;
                for options in [
                    SignatureOptions::default(),
                    SignatureOptions {
                        verbose: true,
                        deep: true,
                        heuristic: true,
                        ..Default::default()
                    },
                ] {
                    for bytes in [
                        &b"Headerless text.\n"[..],
                        &b"[1tracker module]\r\n"[..],
                        &b"IMPM"[..],
                        &b"MThd\0\0\0\x06"[..],
                        &[0; 1084][..],
                        &[0xff; 600][..],
                    ] {
                        let info = crate::formats::inspect(bytes);
                        let meta = group_image("Binary", &info, bytes, &options, "sample.bin");
                        let run = |script: &str| {
                            let (mut ctx, _) = context_from_image(
                                &db,
                                &info,
                                Arc::from(bytes),
                                &options,
                                &[],
                                &meta,
                                None,
                            )
                            .unwrap();
                            let js = format!("(function(){{\n{script}\nreturn detect();\n}})();");
                            let result = ctx
                                .eval(Source::from_bytes(&js))
                                .map(|v| v.to_boolean())
                                .map_err(|e| e.to_string());
                            let hits = ctx.get_data::<Host>().unwrap().results.borrow().clone();
                            (result, hits)
                        };
                        let slim = prune(&full, bytes, &options).unwrap();
                        assert!(slim.len() < full.len());
                        assert_eq!(slim.lines().count(), full.lines().count());
                        let reference = run(&full);
                        assert_eq!(run(&slim), reference);
                        matched |= !reference.1.is_empty();
                    }
                }
                assert!(matched, "positive audio control must still run");
            })
            .unwrap()
            .join()
            .unwrap();
    }
}
