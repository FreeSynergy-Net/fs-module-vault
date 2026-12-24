//! The identity of a peer from what the transport measured: a proven image is judged alone, no proof is no identity (G3).
//!
//! Pattern: Specification test of the mapping `identify_peer`; `Caller::peer_image` is set only by the Windows accept of fs-rpc,
//! so the pure mapping is tested here and the real accept path in `hygiene_windows.rs`.
use std::path::Path;

use fs_kernel_trusted_path::ImagePath;
use fs_vault_service::SystemHygiene;

fn image(p: &Path) -> ImagePath {
    ImagePath::from_path(p).unwrap()
}

#[test]
fn nothing_measured_is_no_identity() {
    assert_eq!(SystemHygiene::standard().identify_peer(None, None), None);
}

#[test]
fn a_proven_image_is_judged_like_any_program_file() {
    let ls = Path::new("/usr/bin/ls");
    let hygiene = SystemHygiene::standard();
    let expected = hygiene.identify_image(&image(ls));
    if expected.is_none() {
        eprintln!("SKIPPED: /usr/bin/ls does not pass the places check here");
        return;
    }
    assert_eq!(hygiene.identify_peer(Some(&image(ls)), None), expected);
}

#[test]
fn a_proven_stranger_image_is_no_identity_even_with_a_pid() {
    let me = image(&std::env::current_exe().unwrap());
    let hygiene = SystemHygiene::standard();
    assert_eq!(hygiene.identify_peer(Some(&me), None), None);
    assert_eq!(
        hygiene.identify_peer(Some(&me), Some(std::process::id())),
        None
    );
}
