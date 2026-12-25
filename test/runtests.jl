# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Jonathan D.A. Jewell (hyperpolymath) <j.d.a.jewell@open.ac.uk>

using Test
using FirmwareAudit
using SHA
using Dates

@testset "FirmwareAudit.jl" begin

    # ── Type construction ──────────────────────────────────────────────
    @testset "FirmwareImage construction" begin
        img = FirmwareImage("/tmp/test.bin", "abc123", "TestVendor", "1.0.0")
        @test img.path == "/tmp/test.bin"
        @test img.hash == "abc123"
        @test img.vendor == "TestVendor"
        @test img.version == "1.0.0"
    end

    @testset "AuditResult construction" begin
        img = FirmwareImage("/tmp/test.bin", "abc123", "TestVendor", "1.0.0")
        ts = now()
        result = AuditResult(img, ["finding1", "finding2"], ts)
        @test result.image === img
        @test length(result.findings) == 2
        @test result.timestamp == ts
    end

    # ── Hash verification ──────────────────────────────────────────────
    @testset "verify_hash" begin
        img = FirmwareImage("/tmp/test.bin", "aaBBcc1234", "V", "1.0")
        @test verify_hash(img, "aabbcc1234") == true
        @test verify_hash(img, "AABBCC1234") == true
        @test verify_hash(img, "different") == false
        @test verify_hash(img, "") == false
    end

    # ── Firmware auditing ──────────────────────────────────────────────
    @testset "audit_firmware with real file" begin
        # Create a temporary firmware image with known content
        tmpfile = tempname()
        content = UInt8[0x7f, 0x45, 0x4c, 0x46, 0x01, 0x01, 0x01, 0x00]  # ELF-like header
        write(tmpfile, content)

        result = audit_firmware(tmpfile; vendor="TestCorp", version="2.0.1")
        @test result.image.path == tmpfile
        @test result.image.vendor == "TestCorp"
        @test result.image.version == "2.0.1"
        @test result.image.hash == bytes2hex(sha256(content))
        @test result.timestamp isa DateTime
        @test !isempty(result.findings)

        rm(tmpfile)
    end

    @testset "audit_firmware missing file" begin
        @test_throws ArgumentError audit_firmware("/nonexistent/firmware.bin")
    end

    @testset "audit_firmware empty file" begin
        tmpfile = tempname()
        write(tmpfile, UInt8[])

        result = audit_firmware(tmpfile)
        @test any(f -> occursin("empty", f), result.findings)

        rm(tmpfile)
    end

    @testset "audit_firmware default vendor/version" begin
        tmpfile = tempname()
        write(tmpfile, UInt8[0x01, 0x02, 0x03])

        result = audit_firmware(tmpfile)
        @test result.image.vendor == "unknown"
        @test result.image.version == "0.0.0"

        rm(tmpfile)
    end

    @testset "audit_firmware hash correctness" begin
        tmpfile = tempname()
        data = rand(UInt8, 1024)
        write(tmpfile, data)

        result = audit_firmware(tmpfile)
        expected_hash = bytes2hex(sha256(data))
        @test result.image.hash == expected_hash
        @test verify_hash(result.image, expected_hash) == true

        rm(tmpfile)
    end

    # ── Known vulnerabilities ──────────────────────────────────────────
    @testset "list_known_vulnerabilities" begin
        vulns = list_known_vulnerabilities("TestVendor")
        @test vulns isa Vector{String}
    end

    # ── Header parsing ─────────────────────────────────────────────────
    @testset "parse_firmware_header formats" begin
        pad(magic) = vcat(Vector{UInt8}(magic), zeros(UInt8, 100))
        @test parse_firmware_header(pad("_FVH")).format === :uefi
        @test parse_firmware_header(pad("ANDROID!")).format === :android_boot
        @test parse_firmware_header(pad("LBIO")).format === :coreboot
        @test parse_firmware_header(pad("\$FPT")).format === :intel_me
        @test parse_firmware_header(pad("\x7fELF")).format === :elf
        @test parse_firmware_header(zeros(UInt8, 100)).format === :unknown
        @test parse_firmware_header(UInt8[0x01]).format === :unknown

        # A real UEFI volume carries _FVH at byte offset 40, not at the start.
        volume = vcat(zeros(UInt8, 40), Vector{UInt8}("_FVH"), zeros(UInt8, 60))
        @test parse_firmware_header(volume).format === :uefi
    end

    @testset "parse_firmware_header U-Boot fields" begin
        data = zeros(UInt8, 128)
        data[1:4] = [0x27, 0x05, 0x19, 0x56]
        data[13:16] = [0x00, 0x00, 0x10, 0x00]   # data size
        data[21:24] = [0x80, 0x00, 0x80, 0x00]   # entry point
        data[33:38] = Vector{UInt8}("kernel")
        header = parse_firmware_header(data)
        @test header isa FirmwareHeader
        @test header.format === :uboot
        @test header.header_size == 64
        @test header.image_size == 0x1000
        @test header.entry_point == 0x80008000
        @test occursin("'kernel'", header.description)
    end

    # ── Entropy analysis ───────────────────────────────────────────────
    @testset "analyse_entropy" begin
        uniform = repeat(collect(0x00:0xff), 16)      # exactly 8 bits/byte
        profile = analyse_entropy(vcat(zeros(UInt8, 4096), uniform))
        @test profile isa EntropyProfile
        @test profile.block_entropies ≈ [0.0, 8.0]
        @test profile.low_entropy_regions == [1:4096]
        @test profile.high_entropy_regions == [4097:8192]
        @test analyse_entropy(repeat(UInt8[0, 1], 50)).overall_entropy ≈ 1.0
        @test analyse_entropy(UInt8[]).overall_entropy == 0.0
    end

    # ── String extraction ──────────────────────────────────────────────
    @testset "extract_strings" begin
        data = vcat(UInt8[0x00], Vector{UInt8}("firmware"), UInt8[0x00],
                    Vector{UInt8}("abc"), UInt8[0xff], Vector{UInt8}("trailing"))
        @test extract_strings(data) == ["firmware", "trailing"]
        @test extract_strings(data; min_length=3) == ["firmware", "abc", "trailing"]
        @test isempty(extract_strings(UInt8[]))
    end

    @testset "audit_firmware reports findings" begin
        tmpfile = tempname()
        write(tmpfile, vcat(Vector{UInt8}("ANDROID!"), zeros(UInt8, 8192),
                            Vector{UInt8}("password=hunter2"), zeros(UInt8, 16)))
        result = audit_firmware(tmpfile; vendor="Intel")
        @test any(f -> occursin("Hardcoded password", f), result.findings)
        @test any(f -> occursin("android_boot", f), result.findings)
        @test any(f -> occursin("low-entropy region", f), result.findings)
        for cve in list_known_vulnerabilities("intel")
            @test any(f -> occursin(cve, f), result.findings)
        end
        rm(tmpfile)
    end

    @testset "audit_firmware matches real version banners" begin
        function severities(text)
            tmpfile = tempname()
            write(tmpfile, vcat(fill(0xff, 300), Vector{UInt8}(text), zeros(UInt8, 4)))
            findings = audit_firmware(tmpfile).findings
            rm(tmpfile)
            return filter(f -> occursin(r"^(CRITICAL|HIGH|MEDIUM):", f), findings)
        end
        for (text, expected) in [
            "BusyBox v1.21.1 (2013-07-08)" => "Outdated BusyBox",
            "OpenSSL 1.0.2k  26 Jan 2017" => "OpenSSL 1.0.x",
            "OpenSSL 0.9.8zg 11 Jun 2015" => "OpenSSL 0.x",
            "openssl 1.0.2" => "OpenSSL 1.0.x",
            "SSH-2.0-dropbear_0.52" => "Outdated SSH",
            "Dropbear sshd v0.52" => "Outdated SSH",
            "libcurl/6.5" => "Outdated curl",
            "Password=hunter2" => "Hardcoded password",
            "API_KEY=abcdef" => "Hardcoded API/secret key",
        ]
            found = severities(text)
            @test length(found) == 1 && occursin(expected, only(found))
        end
        for text in ["OpenSSH_10.0p2", "OpenSSH_9.0", "SSH-2.0-dropbear_2024.86",
                     "OpenSSL 3.0.13", "BusyBox v1.36.1", "libcurl/8.5.0"]
            @test isempty(severities(text))
        end
    end

    @testset "list_known_vulnerabilities lookup" begin
        # CVE-2023-44487 is the HTTP/2 rapid reset flaw, not a Broadcom one.
        @test !any(contains("CVE-2023-44487"), list_known_vulnerabilities("broadcom"))
        @test !isempty(list_known_vulnerabilities("intel"))
        @test list_known_vulnerabilities(" INTEL ") == list_known_vulnerabilities("intel")
        @test isempty(list_known_vulnerabilities("no-such-vendor"))
    end

    # ── Point-to-point integration ─────────────────────────────────────
    @testset "Point-to-point: audit → verify round-trip" begin
        tmpfile = tempname()
        data = UInt8[0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE]
        write(tmpfile, data)

        # Audit the firmware
        result = audit_firmware(tmpfile; vendor="Acme", version="3.1.4")

        # Verify hash matches independently computed hash
        expected = bytes2hex(sha256(data))
        @test verify_hash(result.image, expected)

        # Verify wrong hash fails
        @test !verify_hash(result.image, "0000000000000000")

        rm(tmpfile)
    end

    @testset "End-to-end: multi-image audit pipeline" begin
        images = String[]
        results = AuditResult[]

        # Create multiple firmware images
        for i in 1:5
            tmpfile = tempname()
            data = rand(UInt8, 256 * i)
            write(tmpfile, data)
            push!(images, tmpfile)

            result = audit_firmware(tmpfile; vendor="Vendor$i", version="$i.0.0")
            push!(results, result)
        end

        # Verify all results are distinct
        hashes = [r.image.hash for r in results]
        @test length(unique(hashes)) == 5

        # Verify all timestamps are valid
        @test all(r -> r.timestamp <= now(), results)

        # Verify vendor/version propagation
        for (i, r) in enumerate(results)
            @test r.image.vendor == "Vendor$i"
            @test r.image.version == "$i.0.0"
        end

        # Clean up
        foreach(rm, images)
    end

    # ── Benchmarks ─────────────────────────────────────────────────────
    @testset "Performance: audit 1MB firmware" begin
        tmpfile = tempname()
        data = rand(UInt8, 1024 * 1024)
        write(tmpfile, data)

        t = @elapsed begin
            for _ in 1:10
                audit_firmware(tmpfile)
            end
        end
        @test t < 30.0  # 10 audits of 1MB should complete within 30s

        rm(tmpfile)
    end
end
