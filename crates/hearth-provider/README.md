# hearth-provider

The Hearth provider: message-kit's `RemoteTransport` over a Hearth hub session
(stage S1d of the BenixOS network-transparency plan). Two message-kit `Router`s
on two nodes talk through the hub with no forwarded port and no socket between
the nodes. Read the crate docs (`src/lib.rs`) for the carriage, the receive-path
checks, and the limits it inherits from the hub.

```text
node A                                   hub                                node B
Router --Messenger::request(TPublish)--> provider A
         seal(frame) -> EPHEMERAL publish to account/<a>/device/<B> ---------> provider B
                                                       signed-frame check (S1c), PeerPolicy,
                                                       Routes[payload_type] -> Router.push
         provider A <------ sealed EPHEMERAL reply to account/<a>/device/<A> -- reply frame
```

* Status: stacked on the S1c signed-frame work (PR #48), which is itself not a
  protocol feature until the public spec amendment lands. Every frame is signed
  and authenticated; `PeerPolicy` (deny by default) decides which authenticated
  devices may call what.
* Linux and Android only (the provider registers a never-exposed endpoint on the
  `Router`, which needs `Router::register`).
* Live tests need a throwaway hub and Redis; see the header of
  `tests/live_two_routers.rs`. They soft-skip without one.

```sh
QR_HUB_URL=ws://127.0.0.1:<port>/v1 QR_REDIS_URL=redis://127.0.0.1:<port> \
  cargo test -p hearth-provider -- --test-threads=1
```
