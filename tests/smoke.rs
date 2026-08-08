use msldap_ext::{
    DirSyncControl, ExtendedDn, ExtendedDnFormat, ExtendedDnRequest, PagedResults, SdFlags,
    ShowDeleted, VirtualListView, DIRSYNC_OID, EXTENDED_DN_OID, PAGED_RESULTS_OID, SD_FLAGS_OID,
    SHOW_DELETED_OID, VLV_OID,
};

#[test]
fn paged_results_roundtrip_initial() {
    let p = PagedResults::new(1000);
    let bytes = p.encode();
    // SEQUENCE { INTEGER 1000 (0x03E8), OCTET STRING "" }
    // SEQUENCE len=6 { INTEGER(2)=03E8, OCTET STRING(0) }
    assert_eq!(bytes, vec![0x30, 0x06, 0x02, 0x02, 0x03, 0xE8, 0x04, 0x00]);
    let back = PagedResults::decode(&bytes).unwrap();
    assert_eq!(back.page_size, 1000);
    assert!(back.is_end()); // empty cookie
}

#[test]
fn paged_results_roundtrip_with_cookie() {
    let p = PagedResults::with_cookie(500, vec![0xDE, 0xAD, 0xBE, 0xEF]);
    let bytes = p.encode();
    let back = PagedResults::decode(&bytes).unwrap();
    assert_eq!(back.page_size, 500);
    assert_eq!(back.cookie, Some(vec![0xDE, 0xAD, 0xBE, 0xEF]));
    assert!(!back.is_end());
}

#[test]
fn sd_flags_semantics_and_roundtrip() {
    assert_eq!(SdFlags::owner_dacl().0, 0x5);
    assert_eq!(SdFlags::sacl().0, 0x8);
    let f = SdFlags::owner_dacl();
    let bytes = f.encode();
    let back = SdFlags::decode(&bytes).unwrap();
    assert_eq!(back, f);
}

#[test]
fn dirsync_roundtrip() {
    let d = DirSyncControl::initial(0x1, 1024 * 64);
    let bytes = d.encode();
    let back = DirSyncControl::decode(&bytes).unwrap();
    assert_eq!(back, d);
}

#[test]
fn dirsync_with_cookie_roundtrip() {
    let d = DirSyncControl {
        flags: 0x800,
        max_attribute_count: 8192,
        cookie: vec![1, 2, 3, 4, 5, 6, 7, 8],
    };
    let bytes = d.encode();
    let back = DirSyncControl::decode(&bytes).unwrap();
    assert_eq!(back, d);
}

#[test]
fn extended_dn_parse_with_sid() {
    let raw = "<GUID=abc12345-1234-5678-9abc-def012345678>;<SID=S-1-5-21-1-2-3-500>;CN=Administrator,CN=Users,DC=corp,DC=example,DC=com";
    let e = ExtendedDn::parse(raw).unwrap();
    assert_eq!(e.dn, "CN=Administrator,CN=Users,DC=corp,DC=example,DC=com");
    assert_eq!(e.sid.as_deref(), Some(b"S-1-5-21-1-2-3-500".as_ref()));
    assert_eq!(e.guid.to_string(), "abc12345-1234-5678-9abc-def012345678");
}

#[test]
fn extended_dn_parse_no_sid() {
    let raw = "<GUID=abc12345-1234-5678-9abc-def012345678>;OU=Servers,DC=corp,DC=example,DC=com";
    let e = ExtendedDn::parse(raw).unwrap();
    assert_eq!(e.dn, "OU=Servers,DC=corp,DC=example,DC=com");
    assert!(e.sid.is_none());
}

#[test]
fn extended_dn_request_encode() {
    let r = ExtendedDnRequest::new(ExtendedDnFormat::Standard);
    let bytes = r.encode();
    assert_eq!(bytes, vec![0x30, 0x03, 0x02, 0x01, 0x01]);
}

#[test]
fn show_deleted_marker() {
    assert_eq!(ShowDeleted.encode(), Vec::<u8>::new());
}

#[test]
fn vlv_by_offset_encodes() {
    let v = VirtualListView::by_offset(0, 24, 1, 0);
    let bytes = v.encode();
    // top-level SEQUENCE tag
    assert_eq!(bytes[0], 0x30);
    // contains a context-[0] constructed subelement somewhere
    assert!(bytes.contains(&0xA0));
}

#[test]
fn oids_are_the_ms_registered_ones() {
    assert_eq!(PAGED_RESULTS_OID, "1.2.840.113556.1.4.319");
    assert_eq!(EXTENDED_DN_OID, "1.2.840.113556.1.4.529");
    assert_eq!(SD_FLAGS_OID, "1.2.840.113556.1.4.801");
    assert_eq!(SHOW_DELETED_OID, "1.2.840.113556.1.4.417");
    assert_eq!(DIRSYNC_OID, "1.2.840.113556.1.4.841");
    assert_eq!(VLV_OID, "2.16.840.1.113730.3.4.9");
}
