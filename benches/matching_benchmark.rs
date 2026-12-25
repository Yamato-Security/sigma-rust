use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use serde_json::json;
use sigma_rust::{Event, Rule, check_rule};
use std::hint::black_box;

fn rule_match_benchmark(c: &mut Criterion) {
    let rule_yaml = r#"
title: Rule for benchmarking
logsource:
detection:
    selection_filename_suffix:
        TargetFilename: ':\temp\'
        TargetFilename|endswith: .exe
    selection_image_suffix:
        Image: ':\temp\'
    condition: all of them
        "#;

    let rule: Rule = yaml_serde::from_str(rule_yaml).unwrap();

    let event: Event = json!( {
        "EventID": 4624,
        "LogName": "Security",
        "TimeCreated": "2023-10-01T12:34:56.789Z",
        "EventRecordID": 123456,
        "Channel": "Security",
        "Computer": "DESKTOP-1234ABCD",
        "UserData": {
            "SubjectUserName": "johndoe",
            "SubjectDomainName": "WORKGROUP",
            "SubjectLogonId": "0x123456",
            "TargetUserName": "johndoe",
            "TargetDomainName": "WORKGROUP",
            "TargetLogonId": "0x654321",
            "LogonType": 2,
            "LogonProcessName": "User32",
            "AuthenticationPackageName": "Negotiate",
            "WorkstationName": "DESKTOP-1234ABCD",
            "LogonGuid": "{00000000-0000-0000-0000-000000000000}",
            "TransmittedServices": "-",
            "LmPackageName": "-",
            "KeyLength": 0,
            "ProcessId": 1234,
            "ProcessName": "C:\\Windows\\System32\\winlogon.exe",
            "IpAddress": "192.168.1.100",
            "IpPort": "12345"
        },
        "SomeKey": {
            "SomeValue": "yes"
        },
        "TargetFilename": "C:\\temp\\autoit3.exe",
        "Image": "C:\\temp\\hello.au3"
    })
    .try_into()
    .unwrap();

    c.bench_function("rule_match", |b| {
        b.iter(|| check_rule(black_box(&rule), black_box(&event)))
    });
}

fn literal_matching(c: &mut Criterion) {
    let mut group = c.benchmark_group("literal_miss");
    for (name, selection) in [
        ("exact", "Message: needle"),
        ("prefix", "Message|startswith: needle"),
        ("contains_any", "Message|contains: [needle, thread, spool]"),
    ] {
        let rule = sigma_rust::rule_from_yaml(&format!(
            "title: Literal benchmark\nlogsource: {{}}\ndetection:\n  s:\n    {selection}\n  condition: s"
        ))
        .unwrap();
        // Only contains_any should need to read the entire field on a first-byte mismatch.
        for size in [128, 65_536] {
            let event = Event::from([("Message", "x".repeat(size))]);
            assert!(!check_rule(&rule, &event));
            group.bench_with_input(BenchmarkId::new(name, size), &event, |b, event| {
                b.iter(|| check_rule(black_box(&rule), black_box(event)))
            });
        }
    }
    group.finish();
}

criterion_group!(benches, rule_match_benchmark, literal_matching);
criterion_main!(benches);
