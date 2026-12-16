//! Windows: the program behind the other end of a named pipe, as the vault's hygiene sees it.
//!
//! Pattern: Strategy (the Windows kind of "how the program file of a peer is found"; the Linux kind reads `/proc/<pid>/exe`) –
//! both end in [`SystemHygiene::identify_image`], so the shape rule and the check of the places are written once.
//!
//! The process is held through ONE handle opened for judging only (`PeerProcess::of_client_to_judge_since`): the vault can look at
//! the peer and can never end it, and the open PROVES that the process is the peer (it began before the accept, the pipe still
//! names it, it still runs). A peer that is not proven (`PeerNotProven`) or cannot be looked at has no identity: fail closed.
//! As everywhere in the hygiene, an identity never grants; it only keeps a program from being a stranger.

use std::os::windows::io::AsRawHandle;

use fs_trusted_path::ConnectedAt;
use fs_trusted_path::windows::PeerProcess;

use crate::hygiene::SystemHygiene;
use crate::program_file::ProgramFile;

impl SystemHygiene {
    /// The identity of the program on the CLIENT end of `pipe`, which the server accepted at `accepted`
    /// (`Caller::connected_at` of fs-rpc): the process is proven to be the peer, then its image is judged like any program file.
    #[must_use]
    pub fn identify_pipe(
        &self,
        pipe: &impl AsRawHandle,
        accepted: ConnectedAt,
    ) -> Option<ProgramFile> {
        let peer = { let _ = accepted; PeerProcess::of_client_to_judge(pipe) }.ok()?;
        self.identify_image(peer.image())
    }
}
