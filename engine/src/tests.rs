mod tests {
    use super::*;
    use isideload::SideloadError;
    #[test]
    fn removed_store_signature_is_allowed_but_normal_resources_are_protected() {
        let root = std::env::temp_dir().join(format!("rs-store-metadata-{}", std::process::id()));
        let app = root.join("tree/Payload/test.app");
        fs::create_dir_all(app.join("SC_Info")).unwrap();
        fs::create_dir_all(app.join("assets/SC_Info")).unwrap();
        fs::write(app.join("SC_Info/test.sinf"), b"obsolete store signature").unwrap();
        fs::write(
            app.join("assets/SC_Info/keep.bin"),
            b"protected application resource",
        )
        .unwrap();
        pack_signed(&root.join("tree"), &root.join("original.ipa")).unwrap();
        fs::remove_dir_all(app.join("SC_Info")).unwrap();
        pack_signed(&root.join("tree"), &root.join("signed.ipa")).unwrap();
        // Reproduces beta 0.5.0's ZipError::FileNotFound before the fix.
        verify_resources(&root.join("original.ipa"), &root.join("signed.ipa")).unwrap();
        fs::remove_file(app.join("assets/SC_Info/keep.bin")).unwrap();
        pack_signed(&root.join("tree"), &root.join("missing.ipa")).unwrap();
        assert!(verify_resources(&root.join("original.ipa"), &root.join("missing.ipa")).is_err());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn local_archive_error_is_not_an_authentication_error() {
        let e: Report = report!(io::Error::from_raw_os_error(5))
            .context("archive_pack_failed")
            .into();
        let message = safe_error(&e);
        assert!(message.contains("重新打包"));
        assert!(message.contains("/5"));
        assert!(!message.contains("认证"));
    }
    fn synthetic_macho(executable: bool) -> Vec<u8> {
        fn put(d: &mut [u8], p: usize, v: u32) {
            d[p..p + 4].copy_from_slice(&v.to_le_bytes());
        }
        fn long(d: &mut [u8], p: usize, v: u64) {
            d[p..p + 8].copy_from_slice(&v.to_le_bytes());
        }
        let mut d = vec![0; 512];
        put(&mut d, 0, 0xfeedfacf);
        put(&mut d, 4, 0x100000c);
        put(&mut d, 12, if executable { 2 } else { 6 });
        put(&mut d, 16, 3);
        put(&mut d, 20, 160);
        for (p, name, off, size, va) in [
            (32, "__TEXT", 0, 512, 0x100000000),
            (104, "__LINKEDIT", 512, 0, 0x100004000),
        ] {
            put(&mut d, p, 25);
            put(&mut d, p + 4, 72);
            d[p + 8..p + 8 + name.len()].copy_from_slice(name.as_bytes());
            long(&mut d, p + 24, va);
            long(&mut d, p + 32, 16384);
            long(&mut d, p + 40, off);
            long(&mut d, p + 48, size);
            put(&mut d, p + 56, 7);
            put(&mut d, p + 60, if off == 0 { 5 } else { 1 });
        }
        put(&mut d, 176, 0x1d);
        put(&mut d, 180, 16);
        put(&mut d, 184, 512);
        d
    }
    #[test]
    fn real_generated_nested_signature_omits_permissions() {
        use apple_codesign_quick::{MachOSigningConfig, sign_macho_data};
        let mut entitlements = plist::Dictionary::new();
        entitlements.insert("get-task-allow".into(), plist::Value::Boolean(true));
        let config = MachOSigningConfig::new("org.example.synthetic", "TESTTEAM", &entitlements, None);
        for executable in [false, true] {
            let b = sign_macho_data(
                std::path::Path::new("synthetic"),
                &synthetic_macho(executable),
                &config,
            )
            .unwrap();
            assert_eq!(signature_guard::check(&b, "TESTTEAM", false).unwrap(), 1);
            assert!(signature_guard::check(&b, "OTHERTEAM", false).is_err());
            assert!(signature_guard::check(&b, "TESTTEAM", true).is_err());
            let off = u32::from_le_bytes(b[184..188].try_into().unwrap()) as usize;
            let blob = &b[off..];
            let count = u32::from_be_bytes(blob[8..12].try_into().unwrap()) as usize;
            let slots: Vec<_> = (0..count)
                .map(|i| u32::from_be_bytes(blob[12 + i * 8..16 + i * 8].try_into().unwrap()))
                .collect();
            assert_eq!(slots.contains(&5), executable);
            assert_eq!(slots.contains(&7), executable);
        }
    }
    #[test]
    fn signature_guard_rejects_bad_bounds_and_recursive_fat() {
        for n in 0..40 {
            assert!(signature_guard::check(&vec![0; n], "TESTTEAM", false).is_err());
        }
        let mut b = vec![0; 32];
        b[..4].copy_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);
        b[4..8].copy_from_slice(&1u32.to_be_bytes());
        b[20..24].copy_from_slice(&32u32.to_be_bytes());
        assert!(signature_guard::check(&b, "TESTTEAM", false).is_err());
    }
    #[test]
    fn replacement_requires_exact_choice_and_confirmation() {
        let certs: Vec<DevelopmentCertificate> =
            serde_json::from_value(json!([{"serialNumber":"EXACT-ONE"}])).unwrap();
        assert!(
            approved_replacement(&json!({"action":"cancel"}), &certs)
                .unwrap()
                .is_none()
        );
        for reply in [
            json!({}),
            json!({"serial":"EXACT-ONE"}),
            json!({"confirmed":false,"serial":"EXACT-ONE"}),
            json!({"confirmed":true,"serial":"OTHER"}),
            json!({"confirmed":true,"serial":""}),
        ] {
            assert!(approved_replacement(&reply, &certs).is_err());
        }
        assert_eq!(
            approved_replacement(&json!({"confirmed":true,"serial":"EXACT-ONE"}), &certs).unwrap(),
            Some(vec!["EXACT-ONE".into()])
        );
        assert!(approved_replacement(&json!({"confirmed":true,"serial":"EXACT-ONE"}), &[]).is_err());
    }
    #[test]
    fn input_validation() {
        self_test().unwrap();
    }
    #[test]
    fn errors_do_not_echo_apple_message() {
        let e: Report = report!(SideloadError::AuthWithMessage(-22411, "SECRET_SESSION".into())).into();
        let s = safe_error(&e);
        assert!(s.contains("-22411"));
        assert!(!s.contains("SECRET"));
    }
    #[test]
    fn fixed_failure_categories() {
        let e: Report = report!("auth_timeout").into();
        assert!(safe_error(&e).contains("240"));
        let e: Report = report!("Failed to get anisette client info").into();
        assert!(safe_error(&e).contains("辅助服务"));
    }
    #[test]
    fn selected_ipa_supplies_bundle_id() {
        let root = std::env::temp_dir().join(format!("rs-bundle-test-{}", std::process::id()));
        fs::create_dir_all(root.join("tree/Payload/other.app")).unwrap();
        fs::write(root.join("tree/Payload/other.app/Info.plist"),b"<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>CFBundleIdentifier</key><string>org.example.another</string></dict></plist>").unwrap();
        pack_signed(&root.join("tree"), &root.join("another.ipa")).unwrap();
        assert_eq!(
            original_bundle(&root.join("another.ipa")).unwrap(),
            "org.example.another"
        );
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn existing_output_is_preserved() {
        let p = std::env::temp_dir().join(format!("rs-no-overwrite-{}", std::process::id()));
        fs::write(&p, b"original").unwrap();
        assert!(write_new(&p, b"replacement").is_err());
        assert_eq!(fs::read(&p).unwrap(), b"original");
        fs::remove_file(p).unwrap();
    }
    #[test]
    fn archive_resources_are_checked() {
        let root = std::env::temp_dir().join(format!("rs-zip-test-{}", std::process::id()));
        fs::create_dir_all(root.join("tree/Payload/test.app/Frameworks")).unwrap();
        fs::write(
            root.join("tree/Payload/test.app/assets.bundle"),
            b"unchanged resource",
        )
        .unwrap();
        fs::write(
            root.join("tree/Payload/test.app/Frameworks/ExamplePlugin.dylib"),
            b"test-only",
        )
        .unwrap();
        let info=b"<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>LSSupportsGameMode</key><true/></dict></plist>";
        fs::write(root.join("tree/Payload/test.app/Info.plist"), info).unwrap();
        pack_signed(&root.join("tree"), &root.join("original.ipa")).unwrap();
        pack_signed(&root.join("tree"), &root.join("signed.ipa")).unwrap();
        verify_resources(&root.join("original.ipa"), &root.join("signed.ipa")).unwrap();
        fs::write(root.join("tree/Payload/test.app/Info.plist"),b"<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>LSSupportsGameMode</key><false/></dict></plist>").unwrap();
        pack_signed(&root.join("tree"), &root.join("bad-info.ipa")).unwrap();
        assert!(verify_resources(&root.join("original.ipa"), &root.join("bad-info.ipa")).is_err());
        fs::write(root.join("tree/Payload/test.app/Info.plist"), info).unwrap();
        fs::write(
            root.join("tree/Payload/test.app/assets.bundle"),
            b"incorrect changed resource",
        )
        .unwrap();
        pack_signed(&root.join("tree"), &root.join("bad.ipa")).unwrap();
        assert!(verify_resources(&root.join("original.ipa"), &root.join("bad.ipa")).is_err());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn profile_association_and_expiry() {
        use plist::Value;
        let mut d = plist::Dictionary::new();
        let mut e = plist::Dictionary::new();
        e.insert(
            "application-identifier".into(),
            Value::String("TEAM.com.test.app".into()),
        );
        d.insert("Entitlements".into(), Value::Dictionary(e));
        d.insert(
            "TeamIdentifier".into(),
            Value::Array(vec![Value::String("TEAM".into())]),
        );
        d.insert(
            "ProvisionedDevices".into(),
            Value::Array(vec![Value::String("DEVICE".into())]),
        );
        d.insert(
            "DeveloperCertificates".into(),
            Value::Array(vec![Value::Data(vec![1, 2, 3])]),
        );
        d.insert(
            "ExpirationDate".into(),
            Value::Date((SystemTime::now() + Duration::from_secs(3600)).into()),
        );
        assert!(profile_matches(&d, "TEAM", "com.test.app", "DEVICE", &[1, 2, 3]));
        assert!(profile_matches(&d, "TEAM", "com.test.app", "device", &[1, 2, 3]));
        assert!(!profile_matches(
            &d,
            "TEAM",
            "com.test.other",
            "DEVICE",
            &[1, 2, 3]
        ));
        assert!(!profile_matches(&d, "TEAM", "com.test.app", "OTHER", &[1, 2, 3]));
        assert!(!profile_matches(&d, "TEAM", "com.test.app", "DEVICE", &[9]));
        assert!(!profile_matches(
            &d,
            "OTHER",
            "com.test.app",
            "DEVICE",
            &[1, 2, 3]
        ));
        let mut raw = b"FAKE-CMS".to_vec();
        Value::Dictionary(d.clone()).to_writer_xml(&mut raw).unwrap();
        raw.extend_from_slice(b"FAKE-TRAILER");
        check_downloaded_profile(&raw, "TEAM", "com.test.app", "DEVICE", &[1, 2, 3]).unwrap();
        d.insert(
            "ExpirationDate".into(),
            Value::Date((SystemTime::now() - Duration::from_secs(1)).into()),
        );
        assert!(!profile_matches(&d, "TEAM", "com.test.app", "DEVICE", &[1, 2, 3]));
        assert!(check_downloaded_profile(b"bad", "TEAM", "com.test.app", "DEVICE", &[1, 2, 3]).is_err());
    }

    #[test]
    fn quota_counts_new_ids_only() {
        assert!(check_quota(0, Some(0)).is_ok());
        assert!(check_quota(5, Some(5)).is_ok());
        assert!(check_quota(6, Some(5)).is_err());
        assert!(check_quota(6, None).is_ok());
        assert!(check_quota(6, Some(-1)).is_ok());
    }
    #[test]
    fn extension_profiles_are_kept_separate_and_omission_is_scoped() {
        use apple_codesign_quick::{BundleSigningSettings, sign_bundle};
        let work = std::env::temp_dir().join(format!("rs-ext-test-{}", std::process::id()));
        let main = work.join("tree/Payload/Main.app");
        let ext = main.join("PlugIns/Share.appex");
        fs::create_dir_all(&ext).unwrap();
        for (path, id) in [(&main, "org.test.main"), (&ext, "org.test.main.share")] {
            let mut d = plist::Dictionary::new();
            d.insert("CFBundleIdentifier".into(), plist::Value::String(id.into()));
            d.insert("CFBundleExecutable".into(), plist::Value::String("App".into()));
            plist::to_file_binary(path.join("Info.plist"), &d).unwrap();
            fs::write(path.join("App"), synthetic_macho(true)).unwrap();
        }
        fs::write(main.join("PlugIns/keep.txt"), b"important").unwrap();
        fs::write(main.join("clip\u{f02a}16.mp4"), b"test").unwrap();
        let original = work.join("demo.ipa");
        pack_signed(&work.join("tree"), &original).unwrap();
        for omit in [false, true] {
            let folder = work.join(if omit { "omit" } else { "keep" });
            fs::create_dir(&folder).unwrap();
            let plan = archive::Plan::inspect(&original).unwrap();
            assert_eq!(plan.mapped, 1);
            assert_eq!(plan.extensions.len(), 1);
            let excluded = plan.omitted(omit);
            let mut app = plan.extract(&folder, omit).unwrap();
            let ids = prepare_ids(&mut app, "org.test.main", "org.test.main.TEAM").unwrap();
            let dir = &app.bundle.bundle_dir;
            let mut settings = BundleSigningSettings::new("TEAM", plist::Dictionary::new(), None);
            settings.embedded_mobileprovision = Some(b"MAIN");
            if !omit {
                assert_eq!(ids[1], "org.test.main.TEAM.share");
                settings
                    .embedded_mobileprovisions_by_bundle_id
                    .insert(ids[1].clone(), b"EXT");
                settings
                    .entitlements_by_bundle_id
                    .insert(ids[1].clone(), plist::Dictionary::new());
            }
            sign_bundle(dir, &settings).unwrap();
            assert_eq!(fs::read(dir.join("embedded.mobileprovision")).unwrap(), b"MAIN");
            let nested = dir.join("PlugIns/Share.appex");
            if omit {
                assert!(!nested.exists());
            } else {
                assert_eq!(fs::read(nested.join("embedded.mobileprovision")).unwrap(), b"EXT");
            }
            assert!(dir.join("PlugIns/keep.txt").is_file());
            let resources: plist::Dictionary =
                plist::from_file(dir.join("_CodeSignature/CodeResources")).unwrap();
            assert!(
                resources["files2"]
                    .as_dictionary()
                    .unwrap()
                    .contains_key("clip*16.mp4")
            );
            let out = folder.join("result.ipa");
            pack_signed(&folder.join("ipa-tree"), &out).unwrap();
            verify_selected_resources(&original, &out, &excluded).unwrap();
        }
        fs::remove_dir_all(work).unwrap();
    }
    #[test]
    fn case_collision_and_watch_companion_are_handled_losslessly() {
        use apple_codesign_quick::{BundleSigningSettings, sign_bundle};
        let work = std::env::temp_dir().join(format!("rs-watch-case-{}", std::process::id()));
        if work.exists() {
            fs::remove_dir_all(&work).unwrap();
        }
        fs::create_dir_all(&work).unwrap();
        let ipa = work.join("wechat-like.ipa");
        {
            let file = fs::File::create(&ipa).unwrap();
            let mut z = zip::ZipWriter::new(file);
            let opt = zip::write::SimpleFileOptions::default();
            let mut main_info = plist::Dictionary::new();
            main_info.insert("CFBundleIdentifier".into(), plist::Value::String("com.test.chat".into()));
            main_info.insert("CFBundleExecutable".into(), plist::Value::String("Chat".into()));
            let mut info_bytes = Vec::new();
            plist::to_writer_binary(&mut info_bytes, &main_info).unwrap();
            z.start_file("Payload/Chat.app/Info.plist", opt).unwrap();
            io::Write::write_all(&mut z, &info_bytes).unwrap();
            z.start_file("Payload/Chat.app/Chat", opt).unwrap();
            io::Write::write_all(&mut z, &synthetic_macho(true)).unwrap();
            // Case-colliding resource pair like WeChat's Icon@2x.png / icon@2x.png
            z.start_file("Payload/Chat.app/Icon@2x.png", opt).unwrap();
            io::Write::write_all(&mut z, b"UPPER-ICON-1782").unwrap();
            z.start_file("Payload/Chat.app/icon@2x.png", opt).unwrap();
            io::Write::write_all(&mut z, b"lower-icon-180427").unwrap();
            // Embedded Apple Watch companion app and watch extension
            z.start_file("Payload/Chat.app/Watch/ChatWatch.app/Info.plist", opt).unwrap();
            io::Write::write_all(&mut z, b"watch-plist").unwrap();
            z.start_file("Payload/Chat.app/Watch/ChatWatch.app/PlugIns/WatchExt.appex/Info.plist", opt).unwrap();
            io::Write::write_all(&mut z, b"watch-ext").unwrap();
            z.finish().unwrap();
        }
        let plan = archive::Plan::inspect(&ipa).unwrap();
        assert_eq!(plan.watch_dirs.len(), 1);
        assert!(plan.mapped >= 1);
        let excluded = plan.omitted(false);
        assert!(excluded.contains("Payload/Chat.app/Watch/"));
        let extract_dir = work.join("extract");
        fs::create_dir(&extract_dir).unwrap();
        let mut app = plan.extract(&extract_dir, false).unwrap();
        prepare_ids(&mut app, "com.test.chat", "com.test.chat.TEAM").unwrap();
        let settings = BundleSigningSettings::new("TEAM", plist::Dictionary::new(), None);
        sign_bundle(&app.bundle.bundle_dir, &settings).unwrap();
        assert!(!app.bundle.bundle_dir.join("Watch").exists());
        let resources: plist::Dictionary =
            plist::from_file(app.bundle.bundle_dir.join("_CodeSignature/CodeResources")).unwrap();
        let files2 = resources["files2"].as_dictionary().unwrap();
        assert!(files2.contains_key("Icon@2x.png"));
        assert!(files2.contains_key("icon@2x.png"));
        let out = work.join("signed.ipa");
        pack_signed(&extract_dir.join("ipa-tree"), &out).unwrap();
        verify_selected_resources(&ipa, &out, &excluded).unwrap();
        let mut zout = zip::ZipArchive::new(fs::File::open(&out).unwrap()).unwrap();
        let mut upper = Vec::new();
        io::Read::read_to_end(&mut zout.by_name("Payload/Chat.app/Icon@2x.png").unwrap(), &mut upper).unwrap();
        let mut lower = Vec::new();
        io::Read::read_to_end(&mut zout.by_name("Payload/Chat.app/icon@2x.png").unwrap(), &mut lower).unwrap();
        assert_eq!(upper, b"UPPER-ICON-1782");
        assert_eq!(lower, b"lower-icon-180427");

        // Verify snapshot validation still succeeds even if the source IPA is moved/deleted mid-signing.
        let snap_dir = work.join("snap");
        fs::create_dir(&snap_dir).unwrap();
        let snap_plan = archive::Plan::inspect(&ipa).unwrap();
        let snap_excluded = snap_plan.omitted(false);
        let (_, snapshot) = snap_plan.extract_with_progress(&snap_dir, false, |_| {}).unwrap();
        fs::remove_file(&ipa).unwrap();
        verify_selected_resources_snapshot(&snapshot, &out, &snap_excluded, |_| {}).unwrap();
        let missing_err: Report = verify_selected_resources_snapshot(
            &snapshot,
            &work.join("gone.ipa.partial"),
            &snap_excluded,
            |_| {},
        )
        .context("archive_verify_failed")
        .unwrap_err()
        .into();
        assert!(safe_error(&missing_err).contains("安全软件"), "{}", safe_error(&missing_err));

        // Ensure a stray lowercase info.plist before Info.plist cannot shadow structural metadata.
        let bad_ipa = work.join("shadow-info.ipa");
        {
            let file = fs::File::create(&bad_ipa).unwrap();
            let mut z = zip::ZipWriter::new(file);
            let opt = zip::write::SimpleFileOptions::default();
            let mut main_info = plist::Dictionary::new();
            main_info.insert("CFBundleIdentifier".into(), plist::Value::String("com.test.chat".into()));
            main_info.insert("CFBundleExecutable".into(), plist::Value::String("Chat".into()));
            let mut info_bytes = Vec::new();
            plist::to_writer_binary(&mut info_bytes, &main_info).unwrap();
            z.start_file("Payload/Chat.app/info.plist", opt).unwrap();
            io::Write::write_all(&mut z, b"fake").unwrap();
            z.start_file("Payload/Chat.app/Info.plist", opt).unwrap();
            io::Write::write_all(&mut z, &info_bytes).unwrap();
            z.start_file("Payload/Chat.app/Chat", opt).unwrap();
            io::Write::write_all(&mut z, &synthetic_macho(true)).unwrap();
            z.finish().unwrap();
        }
        assert!(archive::Plan::inspect(&bad_ipa).is_err());

        fs::remove_dir_all(work).unwrap();
    }
    #[test]
    fn safe_error_classifies_team_and_token_failures_without_leaking_secrets() {
        let anisette_under_teams: Report = report!("secret-token-should-not-leak")
            .context("Failed to get anisette headers")
            .context("Failed to list developer teams")
            .into();
        let msg = safe_error(&anisette_under_teams);
        assert!(msg.contains("认证辅助服务连接失败"), "{msg}");
        assert!(!msg.contains("secret-token"));

        let token_status: Report = report!("App token request failed with status code 403")
            .context("Failed to get xcode token from Apple account")
            .into();
        let msg = safe_error(&token_status);
        assert!(msg.contains("403"), "{msg}");
        assert!(msg.contains("开发令牌服务"), "{msg}");

        let bad_bundle: Report = report!("invalid_bundle").into();
        let msg = safe_error(&bad_bundle);
        assert!(msg.contains("包名"), "{msg}");

        let plist_err: Report =
            report!(SideloadError::PlistParseError("raw-secret-xml".into())).into();
        let msg = safe_error(&plist_err);
        assert!(msg.contains("无法解析"), "{msg}");
        assert!(!msg.contains("raw-secret-xml"));

        let gs_http: Report = report!("https://gsa.apple.com/secret")
            .context("Received error response from grandslam")
            .context("Failed to send initial login request")
            .into();
        let msg = safe_error(&gs_http);
        assert!(msg.contains("HTTP 错误"), "{msg}");
        assert!(!msg.contains("gsa.apple.com"));

        let ani_prov: Report = report!("ws-err")
            .context("Failed to connect to provisioning socket")
            .context("Failed to get anisette data for login")
            .into();
        let msg = safe_error(&ani_prov);
        assert!(msg.contains("Anisette"), "{msg}");
        assert!(is_transient_auth_network_error(&ani_prov));

        let gs_reset: Report = report!("https://gsa.apple.com/secret connection reset by peer 10054")
            .context("Failed to send grandslam request")
            .into();
        let msg = safe_error_with_tun(&gs_reset, Some(false));
        assert!(msg.contains("GrandSlam"), "{msg}");
        assert!(msg.contains("连接被重置或中途断开"), "{msg}");
        assert!(!msg.contains("gsa.apple.com"));
        assert!(!msg.contains("secret"));
        assert!(is_transient_auth_network_error(&gs_reset));
        let msg_tun = safe_error_with_tun(&gs_reset, Some(true));
        assert!(msg_tun.contains("TUN"), "{msg_tun}");

        let gs_timeout: Report = report!("operation timed out")
            .context("Failed to fetch URL Bag")
            .into();
        let msg = safe_error_with_tun(&gs_timeout, Some(false));
        assert!(msg.contains("连接超时"), "{msg}");
        assert!(is_transient_auth_network_error(&gs_timeout));

        let gs_503: Report = report!("Received 503 Service Unavailable, no retries left").into();
        assert!(safe_error_with_tun(&gs_503, Some(false)).contains("HTTP 503"));
        assert!(safe_error_with_tun(&gs_503, Some(true)).contains("TUN"));
        assert!(!is_transient_auth_network_error(&gs_503));

        let gs_429: Report = report!("Received 429 Too Many Requests, no retries left").into();
        assert!(safe_error_with_tun(&gs_429, Some(true)).contains("TUN"));
        assert!(is_anisette_error(&ani_prov));

        assert!(!is_transient_auth_network_error(&gs_http));
        let auth_bad: Report =
            report!(SideloadError::AuthWithMessage(-20101, "bad password".into())).into();
        assert!(!is_transient_auth_network_error(&auth_bad));
        assert!(!is_anisette_identity_rejected(&auth_bad));

        let auth_29004: Report =
            report!(SideloadError::AuthWithMessage(-29004, "environment mismatch".into())).into();
        assert!(is_anisette_identity_rejected(&auth_29004));
        assert!(safe_error(&auth_29004).contains("-29004"));
        assert!(safe_error(&auth_29004).contains("系统时间"));

        let auth_22410: Report =
            report!(SideloadError::AuthWithMessage(-22410, "stale state".into())).into();
        assert!(is_anisette_identity_rejected(&auth_22410));
        assert!(safe_error(&auth_22410).contains("-22410"));

        let twofa_rejected: Report =
            report!("Trusted device 2FA rejected (-20209): blocked").into();
        assert!(safe_error(&twofa_rejected).contains("受信任设备双重认证"));
        assert!(!safe_error(&twofa_rejected).contains("-20209"));

        let ws_closed: Report = report!("Provisioning socket closed unexpectedly").into();
        assert!(is_anisette_error(&ws_closed));

        let ag_err: Report = report!("secret-group-body")
            .context("Failed to assign developer app group")
            .into();
        let msg = safe_error(&ag_err);
        assert!(msg.contains("App Groups"), "{msg}");
        assert!(!msg.contains("secret-group-body"));

        let ag_missing: Report = report!("profile_app_group_missing").into();
        let msg = safe_error(&ag_missing);
        assert!(msg.contains("App Groups"), "{msg}");

        let mem_err: Report = report!("secret-mem-response")
            .context("Failed to add increased memory entitlement")
            .into();
        let msg = safe_error(&mem_err);
        assert!(msg.contains("Increased Memory Limit"), "{msg}");
        assert!(!msg.contains("secret-mem-response"));

        let mem_missing: Report = report!("profile_increased_memory_missing").into();
        let msg = safe_error(&mem_missing);
        assert!(msg.contains("Increased Memory Limit"), "{msg}");
    }

    #[test]
    fn app_group_identifier_profile_check_and_alt_sync() {
        use apple_codesign_quick::{MachOSigningConfig, sign_macho_data};
        use plist::Value;

        assert_eq!(
            app_group_identifier("com.test.app.TEAM123", "TEAM123", None),
            "group.com.test.app.TEAM123"
        );
        assert_eq!(
            app_group_identifier(
                "com.kdt.livecontainer.TEAM123",
                "TEAM123",
                Some(&SpecialApp::SideStoreLc)
            ),
            "group.com.SideStore.SideStore.TEAM123"
        );

        let mut d = plist::Dictionary::new();
        let mut e = plist::Dictionary::new();
        e.insert(
            "application-identifier".into(),
            Value::String("TEAM.com.test.app.TEAM".into()),
        );
        e.insert(
            "com.apple.security.application-groups".into(),
            Value::Array(vec![Value::String("group.com.test.app.TEAM".into())]),
        );
        d.insert("Entitlements".into(), Value::Dictionary(e));
        d.insert(
            "TeamIdentifier".into(),
            Value::Array(vec![Value::String("TEAM".into())]),
        );
        d.insert(
            "ProvisionedDevices".into(),
            Value::Array(vec![Value::String("DEVICE".into())]),
        );
        d.insert(
            "DeveloperCertificates".into(),
            Value::Array(vec![Value::Data(vec![1, 2, 3])]),
        );
        d.insert(
            "ExpirationDate".into(),
            Value::Date((SystemTime::now() + Duration::from_secs(3600)).into()),
        );
        assert!(profile_has_app_group(&d, "group.com.test.app.TEAM"));
        assert!(!profile_has_app_group(&d, "group.other"));

        let mut raw = b"FAKE-CMS".to_vec();
        Value::Dictionary(d.clone()).to_writer_xml(&mut raw).unwrap();
        raw.extend_from_slice(b"FAKE-TRAILER");
        check_downloaded_profile_entitlements(
            &raw,
            "TEAM",
            "com.test.app.TEAM",
            "DEVICE",
            &[1, 2, 3],
            Some("group.com.test.app.TEAM"),
            false,
        )
        .unwrap();
        assert!(
            check_downloaded_profile_entitlements(
                &raw,
                "TEAM",
                "com.test.app.TEAM",
                "DEVICE",
                &[1, 2, 3],
                Some("group.com.wrong.TEAM"),
                false,
            )
            .is_err()
        );
        assert!(
            check_downloaded_profile_entitlements(
                &raw,
                "TEAM",
                "com.test.app.TEAM",
                "DEVICE",
                &[1, 2, 3],
                Some("group.com.test.app.TEAM"),
                true,
            )
            .is_err()
        );

        let mut d_mem = d.clone();
        d_mem
            .get_mut("Entitlements")
            .and_then(Value::as_dictionary_mut)
            .unwrap()
            .insert(
                "com.apple.developer.kernel.increased-memory-limit".into(),
                Value::Boolean(true),
            );
        assert!(profile_has_increased_memory(&d_mem));
        let mut raw_mem = b"FAKE-CMS".to_vec();
        Value::Dictionary(d_mem.clone())
            .to_writer_xml(&mut raw_mem)
            .unwrap();
        raw_mem.extend_from_slice(b"FAKE-TRAILER");
        check_downloaded_profile_entitlements(
            &raw_mem,
            "TEAM",
            "com.test.app.TEAM",
            "DEVICE",
            &[1, 2, 3],
            Some("group.com.test.app.TEAM"),
            true,
        )
        .unwrap();

        let dirty_id = AppId {
            app_id_id: "ID1".into(),
            identifier: "com.test.app.TEAM".into(),
            name: "Bad\"Name\\测试".into(),
            features: plist::Dictionary::new(),
            expiration_date: None,
        };
        assert_eq!(sanitize_app_id_for_json(&dirty_id).name, "BadName");
        let empty_id = AppId {
            name: "\"\\中文".into(),
            ..dirty_id
        };
        assert_eq!(sanitize_app_id_for_json(&empty_id).name, "App");

        // Verify signing embeds App Groups & increased-memory-limit in executable XML+DER
        // while keeping dylibs completely free of entitlements.
        let ent = d_mem["Entitlements"].as_dictionary().unwrap().clone();
        let cfg = MachOSigningConfig::new("com.test.app.TEAM", "TEAM", &ent, None);
        let signed_exe = sign_macho_data(
            std::path::Path::new("App"),
            &synthetic_macho(true),
            &cfg,
        )
        .unwrap();
        assert_eq!(signature_guard::check(&signed_exe, "TEAM", false).unwrap(), 1);
        assert!(
            signed_exe
                .windows(b"group.com.test.app.TEAM".len())
                .any(|w| w == b"group.com.test.app.TEAM")
        );
        assert!(
            signed_exe
                .windows(b"increased-memory-limit".len())
                .any(|w| w == b"increased-memory-limit")
        );
        let signed_dylib = sign_macho_data(
            std::path::Path::new("Lib.dylib"),
            &synthetic_macho(false),
            &cfg,
        )
        .unwrap();
        assert_eq!(signature_guard::check(&signed_dylib, "TEAM", false).unwrap(), 1);
        assert!(
            !signed_dylib
                .windows(b"group.com.test.app.TEAM".len())
                .any(|w| w == b"group.com.test.app.TEAM")
        );

        // Verify sync_alt_app_groups updates only bundles that already declare ALTAppGroups.
        let work = std::env::temp_dir().join(format!("rs-ag-sync-{}", std::process::id()));
        let tree = work.join("tree");
        let main = tree.join("Payload/Main.app");
        let ext = main.join("PlugIns/Widget.appex");
        fs::create_dir_all(&ext).unwrap();
        let mut main_info = plist::Dictionary::new();
        main_info.insert("CFBundleIdentifier".into(), Value::String("com.test.app.TEAM".into()));
        main_info.insert(
            "ALTAppGroups".into(),
            Value::Array(vec![Value::String("group.old".into())]),
        );
        plist::to_file_binary(main.join("Info.plist"), &main_info).unwrap();
        let mut ext_info = plist::Dictionary::new();
        ext_info.insert(
            "CFBundleIdentifier".into(),
            Value::String("com.test.app.TEAM.widget".into()),
        );
        plist::to_file_binary(ext.join("Info.plist"), &ext_info).unwrap();
        let mut app = Application::new(main.clone()).unwrap();
        sync_alt_app_groups(&mut app, "group.com.test.app.TEAM").unwrap();
        let reloaded_main: plist::Dictionary = plist::from_file(main.join("Info.plist")).unwrap();
        assert_eq!(
            reloaded_main["ALTAppGroups"].as_array().unwrap()[0].as_string(),
            Some("group.com.test.app.TEAM")
        );
        let reloaded_ext: plist::Dictionary = plist::from_file(ext.join("Info.plist")).unwrap();
        assert!(!reloaded_ext.contains_key("ALTAppGroups"));

        // Verify apply_info_options writes file sharing keys & removes UISupportedDevices without touching protected keys.
        let mut main_info2 = reloaded_main.clone();
        main_info2.insert("LSSupportsGameMode".into(), Value::Boolean(true));
        main_info2.insert(
            "UISupportedDevices".into(),
            Value::Array(vec![Value::String("iPhone16,2".into())]),
        );
        plist::to_file_binary(main.join("Info.plist"), &main_info2).unwrap();
        pack_signed(&tree, &work.join("before_opts.ipa")).unwrap();
        let mut app2 = Application::new(main.clone()).unwrap();
        apply_info_options(&mut app2, true, true).unwrap();
        let after_info: plist::Dictionary = plist::from_file(main.join("Info.plist")).unwrap();
        assert_eq!(after_info.get("UIFileSharingEnabled").and_then(Value::as_boolean), Some(true));
        assert_eq!(
            after_info
                .get("LSSupportsOpeningDocumentsInPlace")
                .and_then(Value::as_boolean),
            Some(true)
        );
        assert!(!after_info.contains_key("UISupportedDevices"));
        assert_eq!(after_info.get("LSSupportsGameMode").and_then(Value::as_boolean), Some(true));
        pack_signed(&tree, &work.join("after_opts.ipa")).unwrap();
        verify_resources(&work.join("before_opts.ipa"), &work.join("after_opts.ipa")).unwrap();

        fs::remove_dir_all(work).unwrap();
    }

    #[test]
    fn anisette_cache_version_and_retry_classification() {
        // Legacy unversioned, v1, v2, or blacklisted-serial cache entries must be rejected.
        assert!(parse_anisette_cache(r#"{"url":"https://ani.iloader.app","state":"abc"}"#).is_none());
        assert!(
            parse_anisette_cache(r#"{"v":1,"url":"https://ani.iloader.app","state":"abc"}"#)
                .is_none()
        );
        assert!(
            parse_anisette_cache(r#"{"v":2,"url":"https://ani.iloader.app","state":"abc"}"#)
                .is_none()
        );
        assert!(
            parse_anisette_cache(
                r#"{"v":3,"url":"https://ani.iloader.app","state":"abc","serial":"C02000000000"}"#
            )
            .is_none()
        );
        assert!(
            parse_anisette_cache(
                r#"{"v":3,"url":"https://ani.iloader.app","state":"abc","serial":"0"}"#
            )
            .is_none()
        );
        assert_eq!(
            parse_anisette_cache(
                r#"{"v":3,"url":"https://mac-ani.jkcoxson.com","state":"abc","serial":"G8W7X2K9PQ"}"#
            ),
            Some((
                "https://mac-ani.jkcoxson.com".to_owned(),
                "abc".to_owned(),
                "G8W7X2K9PQ".to_owned()
            ))
        );
        assert!(
            parse_anisette_cache(
                r#"{"v":3,"url":"https://evil.example","state":"abc","serial":"G8W7X2K9PQ"}"#
            )
            .is_none()
        );

        let e_29004: Report =
            report!(SideloadError::AuthWithMessage(-29004, "env".into())).into();
        let e_22410: Report =
            report!(SideloadError::AuthWithMessage(-22410, "stale".into())).into();
        let e_332000: Report =
            report!(SideloadError::AuthWithMessage(-332000, "transient".into())).into();
        let e_20970: Report =
            report!(SideloadError::AuthWithMessage(-20970, "bad".into())).into();

        assert!(is_anisette_identity_rejected(&e_29004));
        assert!(is_anisette_identity_rejected(&e_22410));
        assert!(is_anisette_identity_rejected(&e_332000));
        assert!(is_auth_29004_error(&e_29004));
        assert!(!is_auth_29004_error(&e_332000));
        // Fresh-identity -20970 must not spin in the 10-round retry loop to avoid account lockout.
        assert!(!is_anisette_identity_rejected(&e_20970));
        assert!(is_auth_20970_error(&e_20970));
        assert!(!is_auth_20970_error(&e_29004));
        assert!(safe_error_with_tun(&e_20970, Some(false)).contains("-20970"));
        assert!(safe_error_with_tun(&e_20970, Some(false)).contains("系统时间"));
        assert!(safe_error_with_tun(&e_20970, Some(true)).contains("TUN"));

        // Corrupt source IPA (CRC mismatch -> InvalidData) reports clear Chinese message.
        let corrupt: Report = report!(io::Error::new(io::ErrorKind::InvalidData, "Invalid checksum"))
            .context("archive_extract_failed")
            .into();
        let corrupt_msg = safe_error(&corrupt);
        assert!(corrupt_msg.contains("损坏文件"));
        assert!(corrupt_msg.contains("原始 IPA 保留"));

        // Transient -332000 gets a dedicated actionable message rather than generic code text.
        let msg_332000 = safe_error(&e_332000);
        assert!(msg_332000.contains("-332000"));
        assert!(msg_332000.contains("临时返回异常"));
    }
}
