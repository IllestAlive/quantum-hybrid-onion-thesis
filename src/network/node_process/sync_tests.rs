use super::*;
use crate::crypto::hybrid_sig::HybridVerifyingKey;
use tokio::net::TcpStream;
use tokio::time::timeout;

async fn incoming(seed: &TcpListener) -> (TcpStream, NetMessage) {
    let (mut stream, _) = seed.accept().await.unwrap();
    let msg = read_message(&mut stream).await.unwrap().unwrap();
    (stream, msg)
}

fn snapshot(request: NetMessage, chain: &Blockchain, key: &HybridSigningKey) -> NetMessage {
    let NetMessage::SeedQuery {
        nonce,
        query: Query::Chain,
    } = request
    else {
        panic!("expected a chain query");
    };
    let answer = Query::Chain.answer(chain);
    let signed = SeedReply::issue(
        0,
        chain.blocks[0].clone(),
        nonce,
        &Query::Chain,
        answer,
        key,
    )
    .unwrap();
    NetMessage::SeedReply(Box::new(signed))
}

#[tokio::test]
async fn block_seven_during_startup_cannot_strand_a_late_validator() {
    let seed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let key = HybridSigningKey::generate().unwrap();
    let mut chain = Blockchain::new(&key, 0).unwrap();
    let config = NodeConfig {
        node_id: 2,
        port: TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap()
            .port(),
        peer_ports: vec![seed.local_addr().unwrap().port()],
        genesis_hash: Some(chain.tip_hash()),
        admin_socket: None,
        pqc_interval: 3,
        block_interval_ms: 100,
    };

    let scenario = async {
        for _ in 1..=3 {
            chain.produce_block(&key, 0).unwrap();
        }
        let (mut stream, query) = incoming(&seed).await;
        write_message(&mut stream, &snapshot(query, &chain, &key))
            .await
            .unwrap();
        let (_, NetMessage::Hello { listen_addr, .. }) = incoming(&seed).await else {
            panic!("missing Hello")
        };
        let (mut startup, query) = incoming(&seed).await;
        for _ in 4..=6 {
            chain.produce_block(&key, 0).unwrap();
        }
        let through_six = snapshot(query, &chain, &key);
        let seven = chain.produce_block(&key, 0).unwrap();

        // Both messages share a connection. The Hello acknowledgement proves
        // the node handled #7 before we release the snapshot ending at #6.
        let mut live = TcpStream::connect(listen_addr).await.unwrap();
        write_message(&mut live, &NetMessage::NewBlock(seven))
            .await
            .unwrap();
        write_message(
            &mut live,
            &NetMessage::Hello {
                node_id: 0,
                listen_addr: seed.local_addr().unwrap().to_string(),
            },
        )
        .await
        .unwrap();
        assert!(matches!(incoming(&seed).await.1, NetMessage::Hello { .. }));
        write_message(&mut startup, &through_six).await.unwrap();

        // No more gossip. The node must notice the gap and ask for it.
        let mut registered = false;
        let mut first_request = true;
        loop {
            let (mut stream, message) = incoming(&seed).await;
            match message {
                NetMessage::NewTransaction(Transaction::RegisterNode(reg)) if !registered => {
                    let vk = HybridVerifyingKey::from_bytes(&reg.verifying_key).unwrap();
                    chain
                        .add_transaction(Transaction::RegisterNode(reg))
                        .unwrap();
                    chain.produce_block(&key, 0).unwrap();
                    chain.grant_validator(&key, 2, vk.fingerprint()).unwrap();
                    chain.produce_block(&key, 0).unwrap();
                    chain.produce_block(&key, 0).unwrap();
                    registered = true;
                }
                NetMessage::SeedQuery { .. } => {
                    assert!(registered);
                    // Close the first connection without a reply. No further
                    // gossip should be needed to trigger the bounded retry.
                    if first_request {
                        first_request = false;
                        continue;
                    }
                    write_message(&mut stream, &snapshot(message, &chain, &key))
                        .await
                        .unwrap();
                    break;
                }
                _ => {}
            }
        }

        // Block 11 is node 2's turn. Acceptance checks the parent hash and grant.
        let (_, NetMessage::NewBlock(block)) = incoming(&seed).await else {
            panic!("missing proposal")
        };
        assert_eq!(block.header.block_number, 11);
        assert_eq!(block.header.validator_id, 2);
        chain.receive_block(block).unwrap();
    };
    tokio::select! {
        result = run_node(config) => panic!("node stopped early: {result:?}"),
        result = timeout(Duration::from_secs(8), scenario) => result.expect("late joiner failed to catch up and propose"),
    }
}

#[tokio::test]
async fn out_of_order_hints_keep_the_highest_target_only_for_the_current_batch() {
    let gaps = BlockGaps::default();
    for number in [7, 9, 7, 8] {
        gaps.report(number);
    }
    assert_eq!(gaps.next().await, 9);
    gaps.report(8);
    assert_eq!(gaps.next().await, 8);
}

#[tokio::test]
async fn stale_or_invalid_snapshots_preserve_local_history_and_grants() {
    let key = HybridSigningKey::generate().unwrap();
    let seed = Blockchain::new(&key, 0).unwrap();
    let pin = seed.tip_hash();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let mut local = NodeState {
        blockchain: Blockchain::from_trusted_genesis(seed.blocks[0].clone()).unwrap(),
        config: NodeConfig {
            node_id: 2,
            port: 0,
            peer_ports: vec![],
            genesis_hash: Some(pin),
            admin_socket: None,
            pqc_interval: 3,
            block_interval_ms: 100,
        },
        seen_blocks: LruCache::new(NonZeroUsize::new(SEEN_CACHE_CAP).unwrap()),
        seen_transactions: LruCache::new(NonZeroUsize::new(SEEN_CACHE_CAP).unwrap()),
    };
    let relay = HybridSigningKey::generate().unwrap();
    queue_registration(&mut local, &relay, &OnionNode::new_classical(2)).unwrap();
    local.blockchain.produce_block(&key, 0).unwrap();
    local
        .blockchain
        .grant_validator(&key, 2, relay.verifying_key().fingerprint())
        .unwrap();
    local.blockchain.produce_block(&key, 0).unwrap();
    let trusted = local.blockchain.blocks.clone();
    let state = Mutex::new(local);

    let mut fork = Blockchain::from_trusted_genesis(trusted[0].clone()).unwrap();
    for _ in 1..=3 {
        fork.produce_block(&key, 0).unwrap();
    }
    let mut invalid = Blockchain::from_trusted_genesis(trusted[0].clone()).unwrap();
    invalid.sync_chain(trusted.clone()).unwrap();
    invalid.produce_block(&relay, 2).unwrap();
    invalid.produce_block(&key, 0).unwrap();
    invalid.blocks.last_mut().unwrap().header.signature.clear();

    for (case, history, signer) in [
        ("stale", &seed, &key),
        ("conflicting", &fork, &key),
        ("bad block", &invalid, &key),
        ("wrong signer", &seed, &relay),
    ] {
        let serve = async {
            let (mut stream, query) = incoming(&listener).await;
            // The node must still be able to process gossip while awaiting the seed.
            assert!(state.try_lock().is_ok());
            let response = snapshot(query, history, signer);
            write_message(&mut stream, &response).await.unwrap();
        };
        let (result, ()) = tokio::join!(sync_from_peer(&addr, pin, &state), serve);
        if case == "stale" {
            assert!(matches!(result, Ok(0)));
        } else {
            assert!(result.is_err(), "{case}");
        }
        let s = state.lock().await;
        assert_eq!(s.blockchain.blocks, trusted);
        assert_eq!(s.blockchain.consensus.validators(), &[0, 2]);
    }
}
