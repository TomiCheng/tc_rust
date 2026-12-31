/// A two-byte TLS cipher suite identifier.
///
/// All wire values can be stored, including unrecognized identifiers.
/// The named identifiers include legacy suites and signaling values.
/// See [RFC 8446, Appendix B.4] for the suites defined by TLS 1.3.
///
/// [RFC 8446, Appendix B.4]: https://www.rfc-editor.org/rfc/rfc8446.html#appendix-B.4
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct CipherSuite(u16);

impl CipherSuite {
    pub const TLS_NULL_WITH_NULL_NULL: Self = Self(0x0000);
    pub const TLS_RSA_WITH_NULL_MD5: Self = Self(0x0001);
    pub const TLS_RSA_WITH_NULL_SHA: Self = Self(0x0002);
    pub const TLS_RSA_EXPORT_WITH_RC4_40_MD5: Self = Self(0x0003);
    pub const TLS_RSA_WITH_RC4_128_MD5: Self = Self(0x0004);
    pub const TLS_RSA_WITH_RC4_128_SHA: Self = Self(0x0005);
    pub const TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5: Self = Self(0x0006);
    pub const TLS_RSA_WITH_IDEA_CBC_SHA: Self = Self(0x0007);
    pub const TLS_RSA_EXPORT_WITH_DES40_CBC_SHA: Self = Self(0x0008);
    pub const TLS_RSA_WITH_DES_CBC_SHA: Self = Self(0x0009);
    pub const TLS_RSA_WITH_3DES_EDE_CBC_SHA: Self = Self(0x000A);
    pub const TLS_DH_DSS_EXPORT_WITH_DES40_CBC_SHA: Self = Self(0x000B);
    pub const TLS_DH_DSS_WITH_DES_CBC_SHA: Self = Self(0x000C);
    pub const TLS_DH_DSS_WITH_3DES_EDE_CBC_SHA: Self = Self(0x000D);
    pub const TLS_DH_RSA_EXPORT_WITH_DES40_CBC_SHA: Self = Self(0x000E);
    pub const TLS_DH_RSA_WITH_DES_CBC_SHA: Self = Self(0x000F);
    pub const TLS_DH_RSA_WITH_3DES_EDE_CBC_SHA: Self = Self(0x0010);
    pub const TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA: Self = Self(0x0011);
    pub const TLS_DHE_DSS_WITH_DES_CBC_SHA: Self = Self(0x0012);
    pub const TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA: Self = Self(0x0013);
    pub const TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA: Self = Self(0x0014);
    pub const TLS_DHE_RSA_WITH_DES_CBC_SHA: Self = Self(0x0015);
    pub const TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA: Self = Self(0x0016);
    pub const TLS_DH_ANON_EXPORT_WITH_RC4_40_MD5: Self = Self(0x0017);
    pub const TLS_DH_ANON_WITH_RC4_128_MD5: Self = Self(0x0018);
    pub const TLS_DH_ANON_EXPORT_WITH_DES40_CBC_SHA: Self = Self(0x0019);
    pub const TLS_DH_ANON_WITH_DES_CBC_SHA: Self = Self(0x001A);
    pub const TLS_DH_ANON_WITH_3DES_EDE_CBC_SHA: Self = Self(0x001B);
    pub const TLS_RSA_WITH_AES_128_CBC_SHA: Self = Self(0x002F);
    pub const TLS_DH_DSS_WITH_AES_128_CBC_SHA: Self = Self(0x0030);
    pub const TLS_DH_RSA_WITH_AES_128_CBC_SHA: Self = Self(0x0031);
    pub const TLS_DHE_DSS_WITH_AES_128_CBC_SHA: Self = Self(0x0032);
    pub const TLS_DHE_RSA_WITH_AES_128_CBC_SHA: Self = Self(0x0033);
    pub const TLS_DH_ANON_WITH_AES_128_CBC_SHA: Self = Self(0x0034);
    pub const TLS_RSA_WITH_AES_256_CBC_SHA: Self = Self(0x0035);
    pub const TLS_DH_DSS_WITH_AES_256_CBC_SHA: Self = Self(0x0036);
    pub const TLS_DH_RSA_WITH_AES_256_CBC_SHA: Self = Self(0x0037);
    pub const TLS_DHE_DSS_WITH_AES_256_CBC_SHA: Self = Self(0x0038);
    pub const TLS_DHE_RSA_WITH_AES_256_CBC_SHA: Self = Self(0x0039);
    pub const TLS_DH_ANON_WITH_AES_256_CBC_SHA: Self = Self(0x003A);
    pub const TLS_RSA_WITH_CAMELLIA_128_CBC_SHA: Self = Self(0x0041);
    pub const TLS_DH_DSS_WITH_CAMELLIA_128_CBC_SHA: Self = Self(0x0042);
    pub const TLS_DH_RSA_WITH_CAMELLIA_128_CBC_SHA: Self = Self(0x0043);
    pub const TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA: Self = Self(0x0044);
    pub const TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA: Self = Self(0x0045);
    pub const TLS_DH_ANON_WITH_CAMELLIA_128_CBC_SHA: Self = Self(0x0046);
    pub const TLS_RSA_WITH_CAMELLIA_256_CBC_SHA: Self = Self(0x0084);
    pub const TLS_DH_DSS_WITH_CAMELLIA_256_CBC_SHA: Self = Self(0x0085);
    pub const TLS_DH_RSA_WITH_CAMELLIA_256_CBC_SHA: Self = Self(0x0086);
    pub const TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA: Self = Self(0x0087);
    pub const TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA: Self = Self(0x0088);
    pub const TLS_DH_ANON_WITH_CAMELLIA_256_CBC_SHA: Self = Self(0x0089);
    pub const TLS_RSA_WITH_CAMELLIA_128_CBC_SHA256: Self = Self(0x00BA);
    pub const TLS_DH_DSS_WITH_CAMELLIA_128_CBC_SHA256: Self = Self(0x00BB);
    pub const TLS_DH_RSA_WITH_CAMELLIA_128_CBC_SHA256: Self = Self(0x00BC);
    pub const TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA256: Self = Self(0x00BD);
    pub const TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256: Self = Self(0x00BE);
    pub const TLS_DH_ANON_WITH_CAMELLIA_128_CBC_SHA256: Self = Self(0x00BF);
    pub const TLS_RSA_WITH_CAMELLIA_256_CBC_SHA256: Self = Self(0x00C0);
    pub const TLS_DH_DSS_WITH_CAMELLIA_256_CBC_SHA256: Self = Self(0x00C1);
    pub const TLS_DH_RSA_WITH_CAMELLIA_256_CBC_SHA256: Self = Self(0x00C2);
    pub const TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA256: Self = Self(0x00C3);
    pub const TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256: Self = Self(0x00C4);
    pub const TLS_DH_ANON_WITH_CAMELLIA_256_CBC_SHA256: Self = Self(0x00C5);
    pub const TLS_RSA_WITH_SEED_CBC_SHA: Self = Self(0x0096);
    pub const TLS_DH_DSS_WITH_SEED_CBC_SHA: Self = Self(0x0097);
    pub const TLS_DH_RSA_WITH_SEED_CBC_SHA: Self = Self(0x0098);
    pub const TLS_DHE_DSS_WITH_SEED_CBC_SHA: Self = Self(0x0099);
    pub const TLS_DHE_RSA_WITH_SEED_CBC_SHA: Self = Self(0x009A);
    pub const TLS_DH_ANON_WITH_SEED_CBC_SHA: Self = Self(0x009B);
    pub const TLS_PSK_WITH_RC4_128_SHA: Self = Self(0x008A);
    pub const TLS_PSK_WITH_3DES_EDE_CBC_SHA: Self = Self(0x008B);
    pub const TLS_PSK_WITH_AES_128_CBC_SHA: Self = Self(0x008C);
    pub const TLS_PSK_WITH_AES_256_CBC_SHA: Self = Self(0x008D);
    pub const TLS_DHE_PSK_WITH_RC4_128_SHA: Self = Self(0x008E);
    pub const TLS_DHE_PSK_WITH_3DES_EDE_CBC_SHA: Self = Self(0x008F);
    pub const TLS_DHE_PSK_WITH_AES_128_CBC_SHA: Self = Self(0x0090);
    pub const TLS_DHE_PSK_WITH_AES_256_CBC_SHA: Self = Self(0x0091);
    pub const TLS_RSA_PSK_WITH_RC4_128_SHA: Self = Self(0x0092);
    pub const TLS_RSA_PSK_WITH_3DES_EDE_CBC_SHA: Self = Self(0x0093);
    pub const TLS_RSA_PSK_WITH_AES_128_CBC_SHA: Self = Self(0x0094);
    pub const TLS_RSA_PSK_WITH_AES_256_CBC_SHA: Self = Self(0x0095);
    pub const TLS_ECDH_ECDSA_WITH_NULL_SHA: Self = Self(0xC001);
    pub const TLS_ECDH_ECDSA_WITH_RC4_128_SHA: Self = Self(0xC002);
    pub const TLS_ECDH_ECDSA_WITH_3DES_EDE_CBC_SHA: Self = Self(0xC003);
    pub const TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA: Self = Self(0xC004);
    pub const TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA: Self = Self(0xC005);
    pub const TLS_ECDHE_ECDSA_WITH_NULL_SHA: Self = Self(0xC006);
    pub const TLS_ECDHE_ECDSA_WITH_RC4_128_SHA: Self = Self(0xC007);
    pub const TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA: Self = Self(0xC008);
    pub const TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA: Self = Self(0xC009);
    pub const TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA: Self = Self(0xC00A);
    pub const TLS_ECDH_RSA_WITH_NULL_SHA: Self = Self(0xC00B);
    pub const TLS_ECDH_RSA_WITH_RC4_128_SHA: Self = Self(0xC00C);
    pub const TLS_ECDH_RSA_WITH_3DES_EDE_CBC_SHA: Self = Self(0xC00D);
    pub const TLS_ECDH_RSA_WITH_AES_128_CBC_SHA: Self = Self(0xC00E);
    pub const TLS_ECDH_RSA_WITH_AES_256_CBC_SHA: Self = Self(0xC00F);
    pub const TLS_ECDHE_RSA_WITH_NULL_SHA: Self = Self(0xC010);
    pub const TLS_ECDHE_RSA_WITH_RC4_128_SHA: Self = Self(0xC011);
    pub const TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA: Self = Self(0xC012);
    pub const TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA: Self = Self(0xC013);
    pub const TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA: Self = Self(0xC014);
    pub const TLS_ECDH_ANON_WITH_NULL_SHA: Self = Self(0xC015);
    pub const TLS_ECDH_ANON_WITH_RC4_128_SHA: Self = Self(0xC016);
    pub const TLS_ECDH_ANON_WITH_3DES_EDE_CBC_SHA: Self = Self(0xC017);
    pub const TLS_ECDH_ANON_WITH_AES_128_CBC_SHA: Self = Self(0xC018);
    pub const TLS_ECDH_ANON_WITH_AES_256_CBC_SHA: Self = Self(0xC019);
    pub const TLS_PSK_WITH_NULL_SHA: Self = Self(0x002C);
    pub const TLS_DHE_PSK_WITH_NULL_SHA: Self = Self(0x002D);
    pub const TLS_RSA_PSK_WITH_NULL_SHA: Self = Self(0x002E);
    pub const TLS_SRP_SHA_WITH_3DES_EDE_CBC_SHA: Self = Self(0xC01A);
    pub const TLS_SRP_SHA_RSA_WITH_3DES_EDE_CBC_SHA: Self = Self(0xC01B);
    pub const TLS_SRP_SHA_DSS_WITH_3DES_EDE_CBC_SHA: Self = Self(0xC01C);
    pub const TLS_SRP_SHA_WITH_AES_128_CBC_SHA: Self = Self(0xC01D);
    pub const TLS_SRP_SHA_RSA_WITH_AES_128_CBC_SHA: Self = Self(0xC01E);
    pub const TLS_SRP_SHA_DSS_WITH_AES_128_CBC_SHA: Self = Self(0xC01F);
    pub const TLS_SRP_SHA_WITH_AES_256_CBC_SHA: Self = Self(0xC020);
    pub const TLS_SRP_SHA_RSA_WITH_AES_256_CBC_SHA: Self = Self(0xC021);
    pub const TLS_SRP_SHA_DSS_WITH_AES_256_CBC_SHA: Self = Self(0xC022);
    pub const TLS_RSA_WITH_NULL_SHA256: Self = Self(0x003B);
    pub const TLS_RSA_WITH_AES_128_CBC_SHA256: Self = Self(0x003C);
    pub const TLS_RSA_WITH_AES_256_CBC_SHA256: Self = Self(0x003D);
    pub const TLS_DH_DSS_WITH_AES_128_CBC_SHA256: Self = Self(0x003E);
    pub const TLS_DH_RSA_WITH_AES_128_CBC_SHA256: Self = Self(0x003F);
    pub const TLS_DHE_DSS_WITH_AES_128_CBC_SHA256: Self = Self(0x0040);
    pub const TLS_DHE_RSA_WITH_AES_128_CBC_SHA256: Self = Self(0x0067);
    pub const TLS_DH_DSS_WITH_AES_256_CBC_SHA256: Self = Self(0x0068);
    pub const TLS_DH_RSA_WITH_AES_256_CBC_SHA256: Self = Self(0x0069);
    pub const TLS_DHE_DSS_WITH_AES_256_CBC_SHA256: Self = Self(0x006A);
    pub const TLS_DHE_RSA_WITH_AES_256_CBC_SHA256: Self = Self(0x006B);
    pub const TLS_DH_ANON_WITH_AES_128_CBC_SHA256: Self = Self(0x006C);
    pub const TLS_DH_ANON_WITH_AES_256_CBC_SHA256: Self = Self(0x006D);
    pub const TLS_RSA_WITH_AES_128_GCM_SHA256: Self = Self(0x009C);
    pub const TLS_RSA_WITH_AES_256_GCM_SHA384: Self = Self(0x009D);
    pub const TLS_DHE_RSA_WITH_AES_128_GCM_SHA256: Self = Self(0x009E);
    pub const TLS_DHE_RSA_WITH_AES_256_GCM_SHA384: Self = Self(0x009F);
    pub const TLS_DH_RSA_WITH_AES_128_GCM_SHA256: Self = Self(0x00A0);
    pub const TLS_DH_RSA_WITH_AES_256_GCM_SHA384: Self = Self(0x00A1);
    pub const TLS_DHE_DSS_WITH_AES_128_GCM_SHA256: Self = Self(0x00A2);
    pub const TLS_DHE_DSS_WITH_AES_256_GCM_SHA384: Self = Self(0x00A3);
    pub const TLS_DH_DSS_WITH_AES_128_GCM_SHA256: Self = Self(0x00A4);
    pub const TLS_DH_DSS_WITH_AES_256_GCM_SHA384: Self = Self(0x00A5);
    pub const TLS_DH_ANON_WITH_AES_128_GCM_SHA256: Self = Self(0x00A6);
    pub const TLS_DH_ANON_WITH_AES_256_GCM_SHA384: Self = Self(0x00A7);
    pub const TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256: Self = Self(0xC023);
    pub const TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384: Self = Self(0xC024);
    pub const TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA256: Self = Self(0xC025);
    pub const TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA384: Self = Self(0xC026);
    pub const TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256: Self = Self(0xC027);
    pub const TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384: Self = Self(0xC028);
    pub const TLS_ECDH_RSA_WITH_AES_128_CBC_SHA256: Self = Self(0xC029);
    pub const TLS_ECDH_RSA_WITH_AES_256_CBC_SHA384: Self = Self(0xC02A);
    pub const TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256: Self = Self(0xC02B);
    pub const TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384: Self = Self(0xC02C);
    pub const TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256: Self = Self(0xC02D);
    pub const TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384: Self = Self(0xC02E);
    pub const TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256: Self = Self(0xC02F);
    pub const TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384: Self = Self(0xC030);
    pub const TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256: Self = Self(0xC031);
    pub const TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384: Self = Self(0xC032);
    pub const TLS_PSK_WITH_AES_128_GCM_SHA256: Self = Self(0x00A8);
    pub const TLS_PSK_WITH_AES_256_GCM_SHA384: Self = Self(0x00A9);
    pub const TLS_DHE_PSK_WITH_AES_128_GCM_SHA256: Self = Self(0x00AA);
    pub const TLS_DHE_PSK_WITH_AES_256_GCM_SHA384: Self = Self(0x00AB);
    pub const TLS_RSA_PSK_WITH_AES_128_GCM_SHA256: Self = Self(0x00AC);
    pub const TLS_RSA_PSK_WITH_AES_256_GCM_SHA384: Self = Self(0x00AD);
    pub const TLS_PSK_WITH_AES_128_CBC_SHA256: Self = Self(0x00AE);
    pub const TLS_PSK_WITH_AES_256_CBC_SHA384: Self = Self(0x00AF);
    pub const TLS_PSK_WITH_NULL_SHA256: Self = Self(0x00B0);
    pub const TLS_PSK_WITH_NULL_SHA384: Self = Self(0x00B1);
    pub const TLS_DHE_PSK_WITH_AES_128_CBC_SHA256: Self = Self(0x00B2);
    pub const TLS_DHE_PSK_WITH_AES_256_CBC_SHA384: Self = Self(0x00B3);
    pub const TLS_DHE_PSK_WITH_NULL_SHA256: Self = Self(0x00B4);
    pub const TLS_DHE_PSK_WITH_NULL_SHA384: Self = Self(0x00B5);
    pub const TLS_RSA_PSK_WITH_AES_128_CBC_SHA256: Self = Self(0x00B6);
    pub const TLS_RSA_PSK_WITH_AES_256_CBC_SHA384: Self = Self(0x00B7);
    pub const TLS_RSA_PSK_WITH_NULL_SHA256: Self = Self(0x00B8);
    pub const TLS_RSA_PSK_WITH_NULL_SHA384: Self = Self(0x00B9);
    pub const TLS_ECDHE_PSK_WITH_RC4_128_SHA: Self = Self(0xC033);
    pub const TLS_ECDHE_PSK_WITH_3DES_EDE_CBC_SHA: Self = Self(0xC034);
    pub const TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA: Self = Self(0xC035);
    pub const TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA: Self = Self(0xC036);
    pub const TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256: Self = Self(0xC037);
    pub const TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384: Self = Self(0xC038);
    pub const TLS_ECDHE_PSK_WITH_NULL_SHA: Self = Self(0xC039);
    pub const TLS_ECDHE_PSK_WITH_NULL_SHA256: Self = Self(0xC03A);
    pub const TLS_ECDHE_PSK_WITH_NULL_SHA384: Self = Self(0xC03B);
    pub const TLS_EMPTY_RENEGOTIATION_INFO_SCSV: Self = Self(0x00FF);
    pub const TLS_RSA_WITH_ARIA_128_CBC_SHA256: Self = Self(0xC03C);
    pub const TLS_RSA_WITH_ARIA_256_CBC_SHA384: Self = Self(0xC03D);
    pub const TLS_DH_DSS_WITH_ARIA_128_CBC_SHA256: Self = Self(0xC03E);
    pub const TLS_DH_DSS_WITH_ARIA_256_CBC_SHA384: Self = Self(0xC03F);
    pub const TLS_DH_RSA_WITH_ARIA_128_CBC_SHA256: Self = Self(0xC040);
    pub const TLS_DH_RSA_WITH_ARIA_256_CBC_SHA384: Self = Self(0xC041);
    pub const TLS_DHE_DSS_WITH_ARIA_128_CBC_SHA256: Self = Self(0xC042);
    pub const TLS_DHE_DSS_WITH_ARIA_256_CBC_SHA384: Self = Self(0xC043);
    pub const TLS_DHE_RSA_WITH_ARIA_128_CBC_SHA256: Self = Self(0xC044);
    pub const TLS_DHE_RSA_WITH_ARIA_256_CBC_SHA384: Self = Self(0xC045);
    pub const TLS_DH_ANON_WITH_ARIA_128_CBC_SHA256: Self = Self(0xC046);
    pub const TLS_DH_ANON_WITH_ARIA_256_CBC_SHA384: Self = Self(0xC047);
    pub const TLS_ECDHE_ECDSA_WITH_ARIA_128_CBC_SHA256: Self = Self(0xC048);
    pub const TLS_ECDHE_ECDSA_WITH_ARIA_256_CBC_SHA384: Self = Self(0xC049);
    pub const TLS_ECDH_ECDSA_WITH_ARIA_128_CBC_SHA256: Self = Self(0xC04A);
    pub const TLS_ECDH_ECDSA_WITH_ARIA_256_CBC_SHA384: Self = Self(0xC04B);
    pub const TLS_ECDHE_RSA_WITH_ARIA_128_CBC_SHA256: Self = Self(0xC04C);
    pub const TLS_ECDHE_RSA_WITH_ARIA_256_CBC_SHA384: Self = Self(0xC04D);
    pub const TLS_ECDH_RSA_WITH_ARIA_128_CBC_SHA256: Self = Self(0xC04E);
    pub const TLS_ECDH_RSA_WITH_ARIA_256_CBC_SHA384: Self = Self(0xC04F);
    pub const TLS_RSA_WITH_ARIA_128_GCM_SHA256: Self = Self(0xC050);
    pub const TLS_RSA_WITH_ARIA_256_GCM_SHA384: Self = Self(0xC051);
    pub const TLS_DHE_RSA_WITH_ARIA_128_GCM_SHA256: Self = Self(0xC052);
    pub const TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384: Self = Self(0xC053);
    pub const TLS_DH_RSA_WITH_ARIA_128_GCM_SHA256: Self = Self(0xC054);
    pub const TLS_DH_RSA_WITH_ARIA_256_GCM_SHA384: Self = Self(0xC055);
    pub const TLS_DHE_DSS_WITH_ARIA_128_GCM_SHA256: Self = Self(0xC056);
    pub const TLS_DHE_DSS_WITH_ARIA_256_GCM_SHA384: Self = Self(0xC057);
    pub const TLS_DH_DSS_WITH_ARIA_128_GCM_SHA256: Self = Self(0xC058);
    pub const TLS_DH_DSS_WITH_ARIA_256_GCM_SHA384: Self = Self(0xC059);
    pub const TLS_DH_ANON_WITH_ARIA_128_GCM_SHA256: Self = Self(0xC05A);
    pub const TLS_DH_ANON_WITH_ARIA_256_GCM_SHA384: Self = Self(0xC05B);
    pub const TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256: Self = Self(0xC05C);
    pub const TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384: Self = Self(0xC05D);
    pub const TLS_ECDH_ECDSA_WITH_ARIA_128_GCM_SHA256: Self = Self(0xC05E);
    pub const TLS_ECDH_ECDSA_WITH_ARIA_256_GCM_SHA384: Self = Self(0xC05F);
    pub const TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256: Self = Self(0xC060);
    pub const TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384: Self = Self(0xC061);
    pub const TLS_ECDH_RSA_WITH_ARIA_128_GCM_SHA256: Self = Self(0xC062);
    pub const TLS_ECDH_RSA_WITH_ARIA_256_GCM_SHA384: Self = Self(0xC063);
    pub const TLS_PSK_WITH_ARIA_128_CBC_SHA256: Self = Self(0xC064);
    pub const TLS_PSK_WITH_ARIA_256_CBC_SHA384: Self = Self(0xC065);
    pub const TLS_DHE_PSK_WITH_ARIA_128_CBC_SHA256: Self = Self(0xC066);
    pub const TLS_DHE_PSK_WITH_ARIA_256_CBC_SHA384: Self = Self(0xC067);
    pub const TLS_RSA_PSK_WITH_ARIA_128_CBC_SHA256: Self = Self(0xC068);
    pub const TLS_RSA_PSK_WITH_ARIA_256_CBC_SHA384: Self = Self(0xC069);
    pub const TLS_PSK_WITH_ARIA_128_GCM_SHA256: Self = Self(0xC06A);
    pub const TLS_PSK_WITH_ARIA_256_GCM_SHA384: Self = Self(0xC06B);
    pub const TLS_DHE_PSK_WITH_ARIA_128_GCM_SHA256: Self = Self(0xC06C);
    pub const TLS_DHE_PSK_WITH_ARIA_256_GCM_SHA384: Self = Self(0xC06D);
    pub const TLS_RSA_PSK_WITH_ARIA_128_GCM_SHA256: Self = Self(0xC06E);
    pub const TLS_RSA_PSK_WITH_ARIA_256_GCM_SHA384: Self = Self(0xC06F);
    pub const TLS_ECDHE_PSK_WITH_ARIA_128_CBC_SHA256: Self = Self(0xC070);
    pub const TLS_ECDHE_PSK_WITH_ARIA_256_CBC_SHA384: Self = Self(0xC071);
    pub const TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256: Self = Self(0xC072);
    pub const TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384: Self = Self(0xC073);
    pub const TLS_ECDH_ECDSA_WITH_CAMELLIA_128_CBC_SHA256: Self = Self(0xC074);
    pub const TLS_ECDH_ECDSA_WITH_CAMELLIA_256_CBC_SHA384: Self = Self(0xC075);
    pub const TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256: Self = Self(0xC076);
    pub const TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384: Self = Self(0xC077);
    pub const TLS_ECDH_RSA_WITH_CAMELLIA_128_CBC_SHA256: Self = Self(0xC078);
    pub const TLS_ECDH_RSA_WITH_CAMELLIA_256_CBC_SHA384: Self = Self(0xC079);
    pub const TLS_RSA_WITH_CAMELLIA_128_GCM_SHA256: Self = Self(0xC07A);
    pub const TLS_RSA_WITH_CAMELLIA_256_GCM_SHA384: Self = Self(0xC07B);
    pub const TLS_DHE_RSA_WITH_CAMELLIA_128_GCM_SHA256: Self = Self(0xC07C);
    pub const TLS_DHE_RSA_WITH_CAMELLIA_256_GCM_SHA384: Self = Self(0xC07D);
    pub const TLS_DH_RSA_WITH_CAMELLIA_128_GCM_SHA256: Self = Self(0xC07E);
    pub const TLS_DH_RSA_WITH_CAMELLIA_256_GCM_SHA384: Self = Self(0xC07F);
    pub const TLS_DHE_DSS_WITH_CAMELLIA_128_GCM_SHA256: Self = Self(0xC080);
    pub const TLS_DHE_DSS_WITH_CAMELLIA_256_GCM_SHA384: Self = Self(0xC081);
    pub const TLS_DH_DSS_WITH_CAMELLIA_128_GCM_SHA256: Self = Self(0xC082);
    pub const TLS_DH_DSS_WITH_CAMELLIA_256_GCM_SHA384: Self = Self(0xC083);
    pub const TLS_DH_ANON_WITH_CAMELLIA_128_GCM_SHA256: Self = Self(0xC084);
    pub const TLS_DH_ANON_WITH_CAMELLIA_256_GCM_SHA384: Self = Self(0xC085);
    pub const TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_GCM_SHA256: Self = Self(0xC086);
    pub const TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_GCM_SHA384: Self = Self(0xC087);
    pub const TLS_ECDH_ECDSA_WITH_CAMELLIA_128_GCM_SHA256: Self = Self(0xC088);
    pub const TLS_ECDH_ECDSA_WITH_CAMELLIA_256_GCM_SHA384: Self = Self(0xC089);
    pub const TLS_ECDHE_RSA_WITH_CAMELLIA_128_GCM_SHA256: Self = Self(0xC08A);
    pub const TLS_ECDHE_RSA_WITH_CAMELLIA_256_GCM_SHA384: Self = Self(0xC08B);
    pub const TLS_ECDH_RSA_WITH_CAMELLIA_128_GCM_SHA256: Self = Self(0xC08C);
    pub const TLS_ECDH_RSA_WITH_CAMELLIA_256_GCM_SHA384: Self = Self(0xC08D);
    pub const TLS_PSK_WITH_CAMELLIA_128_GCM_SHA256: Self = Self(0xC08E);
    pub const TLS_PSK_WITH_CAMELLIA_256_GCM_SHA384: Self = Self(0xC08F);
    pub const TLS_DHE_PSK_WITH_CAMELLIA_128_GCM_SHA256: Self = Self(0xC090);
    pub const TLS_DHE_PSK_WITH_CAMELLIA_256_GCM_SHA384: Self = Self(0xC091);
    pub const TLS_RSA_PSK_WITH_CAMELLIA_128_GCM_SHA256: Self = Self(0xC092);
    pub const TLS_RSA_PSK_WITH_CAMELLIA_256_GCM_SHA384: Self = Self(0xC093);
    pub const TLS_PSK_WITH_CAMELLIA_128_CBC_SHA256: Self = Self(0xC094);
    pub const TLS_PSK_WITH_CAMELLIA_256_CBC_SHA384: Self = Self(0xC095);
    pub const TLS_DHE_PSK_WITH_CAMELLIA_128_CBC_SHA256: Self = Self(0xC096);
    pub const TLS_DHE_PSK_WITH_CAMELLIA_256_CBC_SHA384: Self = Self(0xC097);
    pub const TLS_RSA_PSK_WITH_CAMELLIA_128_CBC_SHA256: Self = Self(0xC098);
    pub const TLS_RSA_PSK_WITH_CAMELLIA_256_CBC_SHA384: Self = Self(0xC099);
    pub const TLS_ECDHE_PSK_WITH_CAMELLIA_128_CBC_SHA256: Self = Self(0xC09A);
    pub const TLS_ECDHE_PSK_WITH_CAMELLIA_256_CBC_SHA384: Self = Self(0xC09B);
    pub const TLS_RSA_WITH_AES_128_CCM: Self = Self(0xC09C);
    pub const TLS_RSA_WITH_AES_256_CCM: Self = Self(0xC09D);
    pub const TLS_DHE_RSA_WITH_AES_128_CCM: Self = Self(0xC09E);
    pub const TLS_DHE_RSA_WITH_AES_256_CCM: Self = Self(0xC09F);
    pub const TLS_RSA_WITH_AES_128_CCM_8: Self = Self(0xC0A0);
    pub const TLS_RSA_WITH_AES_256_CCM_8: Self = Self(0xC0A1);
    pub const TLS_DHE_RSA_WITH_AES_128_CCM_8: Self = Self(0xC0A2);
    pub const TLS_DHE_RSA_WITH_AES_256_CCM_8: Self = Self(0xC0A3);
    pub const TLS_PSK_WITH_AES_128_CCM: Self = Self(0xC0A4);
    pub const TLS_PSK_WITH_AES_256_CCM: Self = Self(0xC0A5);
    pub const TLS_DHE_PSK_WITH_AES_128_CCM: Self = Self(0xC0A6);
    pub const TLS_DHE_PSK_WITH_AES_256_CCM: Self = Self(0xC0A7);
    pub const TLS_PSK_WITH_AES_128_CCM_8: Self = Self(0xC0A8);
    pub const TLS_PSK_WITH_AES_256_CCM_8: Self = Self(0xC0A9);
    pub const TLS_PSK_DHE_WITH_AES_128_CCM_8: Self = Self(0xC0AA);
    pub const TLS_PSK_DHE_WITH_AES_256_CCM_8: Self = Self(0xC0AB);
    pub const TLS_ECDHE_ECDSA_WITH_AES_128_CCM: Self = Self(0xC0AC);
    pub const TLS_ECDHE_ECDSA_WITH_AES_256_CCM: Self = Self(0xC0AD);
    pub const TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8: Self = Self(0xC0AE);
    pub const TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8: Self = Self(0xC0AF);
    pub const TLS_FALLBACK_SCSV: Self = Self(0x5600);
    pub const TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256: Self = Self(0xCCA8);
    pub const TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256: Self = Self(0xCCA9);
    pub const TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256: Self = Self(0xCCAA);
    pub const TLS_PSK_WITH_CHACHA20_POLY1305_SHA256: Self = Self(0xCCAB);
    pub const TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256: Self = Self(0xCCAC);
    pub const TLS_DHE_PSK_WITH_CHACHA20_POLY1305_SHA256: Self = Self(0xCCAD);
    pub const TLS_RSA_PSK_WITH_CHACHA20_POLY1305_SHA256: Self = Self(0xCCAE);
    pub const TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256: Self = Self(0xD001);
    pub const TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384: Self = Self(0xD002);
    pub const TLS_ECDHE_PSK_WITH_AES_128_CCM_8_SHA256: Self = Self(0xD003);
    pub const TLS_ECDHE_PSK_WITH_AES_128_CCM_SHA256: Self = Self(0xD005);
    pub const TLS_AES_128_GCM_SHA256: Self = Self(0x1301);
    pub const TLS_AES_256_GCM_SHA384: Self = Self(0x1302);
    pub const TLS_CHACHA20_POLY1305_SHA256: Self = Self(0x1303);
    pub const TLS_AES_128_CCM_SHA256: Self = Self(0x1304);
    pub const TLS_AES_128_CCM_8_SHA256: Self = Self(0x1305);
    pub const TLS_SM4_GCM_SM3: Self = Self(0x00C6);
    pub const TLS_SM4_CCM_SM3: Self = Self(0x00C7);
    pub const TLS_SHA256_SHA256: Self = Self(0xC0B4);
    pub const TLS_SHA384_SHA384: Self = Self(0xC0B5);
    pub const TLS_GOSTR341112_256_WITH_KUZNYECHIK_CTR_OMAC: Self = Self(0xC100);
    pub const TLS_GOSTR341112_256_WITH_MAGMA_CTR_OMAC: Self = Self(0xC101);
    pub const TLS_GOSTR341112_256_WITH_28147_CNT_IMIT: Self = Self(0xC102);

    /// Stores a numeric identifier.
    ///
    /// 常數時間。
    pub const fn from_u16(id: u16) -> Self {
        Self(id)
    }

    /// Stores the two bytes in wire order.
    ///
    /// 常數時間。
    pub const fn from_be_bytes(bytes: [u8; 2]) -> Self {
        Self::from_u16(u16::from_be_bytes(bytes))
    }

    /// Returns the numeric identifier.
    ///
    /// 常數時間。
    pub const fn as_u16(self) -> u16 {
        self.0
    }

    /// Returns the identifier in wire order.
    ///
    /// 常數時間。
    pub const fn to_be_bytes(self) -> [u8; 2] {
        self.0.to_be_bytes()
    }
}
