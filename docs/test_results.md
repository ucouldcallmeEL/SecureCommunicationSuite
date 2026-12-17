# Test results

Run on 2026-12-17 with Python 3.12.7, PyCryptodome 4.8.0 and pytest 9.2.0 on Darwin.

**69 tests: 69 passed, 0 failed, 0 errors, 0 skipped.**

To reproduce, run `python -m pytest -v` from the repository root.

| Module | Test | What it checks | Result |
|---|---|---|---|
| Hashing | `test_sha256_known_answer` | SHA-256 matches the published digest of `abc` | Pass |
| Hashing | `test_hmac_roundtrip` | HMAC accepts the right message and rejects a changed one | Pass |
| Hashing | `test_hash_functions_come_from_hashing_module` | The app uses the functions in `hashing.py` | Pass |
| Hashing | `test_message_digest_is_checked_and_not_exposed` | A wrong message digest is rejected even when signature and GCM tag are valid; the digest is not visible in the envelope | Pass |
| Hashing | `test_cli_hash_verify` | `hash --verify` detects a modified file and rejects a malformed digest | Pass |
| Hashing | `test_cli_inbox_shows_integrity_result` | `inbox` displays the integrity result for each message | Pass |
| Block cipher | `test_aes_roundtrip` | AES decryption recovers the plaintext | Pass |
| Block cipher | `test_derive_key_deterministic` | The same password and salt give the same 32-byte key | Pass |
| Block cipher | `test_aes_ciphertext_is_not_plaintext_and_nonce_is_fresh` | Plaintext is hidden and encrypting twice gives different output | Pass |
| Block cipher | `test_aes_tamper_wrong_key_wrong_aad` | Changed ciphertext, wrong key and wrong associated data are rejected | Pass |
| Block cipher | `test_file_encryption_at_rest` | Encrypted files hide their content and decrypt correctly | Pass |
| Public key | `test_wrap_unwrap_and_sign_verify` | RSA key wrapping and signatures work; a changed message fails verification | Pass |
| Public key | `test_hybrid_roundtrip` | The recipient can decrypt a hybrid message | Pass |
| Public key | `test_real_pem_and_fingerprint` | Keys are PEM encoded and fingerprints are SHA-256 length | Pass |
| Public key | `test_hybrid_rejects_wrong_recipient_and_tamper` | Wrong recipient, changed ciphertext and wrong sender key are rejected | Pass |
| Authentication | `test_register_login_token` | Registration, login and session tokens work | Pass |
| Authentication | `test_login_rejects_bad_password_and_duplicate_user` | Wrong password, unknown user and duplicate username are rejected | Pass |
| Authentication | `test_register_rejects_short_password` | Passwords under 8 characters are rejected | Pass |
| Authentication | `test_stolen_token_cannot_change_the_password` | Changing the password needs the old password, not just a session | Pass |
| Authentication | `test_usernames_cannot_collide_with_other_key_files` | Reserved usernames and names differing only in case are rejected | Pass |
| Authentication | `test_expired_token_is_rejected` | An expired session token is rejected | Pass |
| Key management | `test_keystore_roundtrip_and_wrong_password` | Stored keys load with the right password only | Pass |
| Key management | `test_rotation_keeps_contacts_and_earlier_messages` | After key rotation, contacts accept the new key and earlier messages stay readable | Pass |
| Key management | `test_interrupted_rotation_recovers[True]` | A connection lost during rotation never loses a key, whether or not the server applied it | Pass |
| Key management | `test_interrupted_rotation_recovers[False]` | A connection lost during rotation never loses a key, whether or not the server applied it | Pass |
| Key management | `test_rotation_needs_the_old_key` | A public key cannot be replaced without the current key's signature | Pass |
| Key management | `test_send_refuses_a_substituted_key` | Nothing is sent if the server swaps the recipient's key | Pass |
| Key management | `test_fetch_keeps_messages_until_the_sender_key_is_trusted` | A message from an untrusted key is flagged and can be read once the key is trusted | Pass |
| Key management | `test_key_cannot_be_attached_to_the_start_of_a_history` | A server cannot insert its own key into a contact's key history | Pass |
| Key management | `test_damaged_contact_file_is_an_error_not_a_fresh_start` | A damaged contacts file is reported, not treated as empty | Pass |
| Key management | `test_password_change_covers_account_keystore_and_sessions` | A password change updates account and keystore and ends other sessions | Pass |
| Key management | `test_tampered_keystore_is_rejected` | A modified keystore file is rejected | Pass |
| Key management | `test_server_private_key_is_encrypted_at_rest` | The server key is encrypted on disk and needs the right password | Pass |
| Key management | `test_plaintext_server_key_is_upgraded_in_place` | An older plaintext server key is encrypted and keeps its identity | Pass |
| Key management | `test_locked_keystore_does_not_drain_inbox` | Failing to unlock the private key does not lose messages | Pass |
| Key management | `test_cli_local_only_password_change` | An interrupted password change can be finished locally | Pass |
| Internet service | `test_frame_roundtrip` | Large frames survive partial socket reads | Pass |
| Internet service | `test_handshake_and_encrypted_json_channel` | The handshake gives a working two-way channel | Pass |
| Internet service | `test_handshake_rejects_wrong_pinned_fingerprint` | A client refuses a server whose key does not match the pin | Pass |
| Internet service | `test_replay_is_rejected` | A replayed frame is rejected | Pass |
| Internet service | `test_reflected_client_frame_is_rejected` | A frame reflected to its sender is rejected | Pass |
| Internet service | `test_wire_traffic_is_encrypted` | Plaintext does not appear on the wire | Pass |
| Internet service | `test_bad_message_does_not_destroy_inbox[junk wrapped key]` | A bad message is marked TAMPERED and messages around it still arrive | Pass |
| Internet service | `test_bad_message_does_not_destroy_inbox[short AES key]` | A bad message is marked TAMPERED and messages around it still arrive | Pass |
| Internet service | `test_bad_message_does_not_destroy_inbox[not UTF-8]` | A bad message is marked TAMPERED and messages around it still arrive | Pass |
| Internet service | `test_bad_message_does_not_destroy_inbox[wrong digest]` | A bad message is marked TAMPERED and messages around it still arrive | Pass |
| Internet service | `test_bad_message_does_not_destroy_inbox[flipped ciphertext]` | A bad message is marked TAMPERED and messages around it still arrive | Pass |
| Internet service | `test_bad_message_does_not_destroy_inbox[non-string fields]` | A bad message is marked TAMPERED and messages around it still arrive | Pass |
| Internet service | `test_bad_message_does_not_destroy_inbox[empty]` | A bad message is marked TAMPERED and messages around it still arrive | Pass |
| Internet service | `test_oversized_frame_is_rejected_before_reading_it` | Network frames over the size limit are refused | Pass |
| Internet service | `test_messages_survive_restart_until_acknowledged` | Messages survive a server restart, are unreadable on disk, and are deleted after confirmation | Pass |
| Internet service | `test_user_cannot_acknowledge_someone_elses_message` | A user cannot delete another user's messages | Pass |
| Internet service | `test_large_inbox_is_fetched_in_pages` | A large inbox arrives complete and in order | Pass |
| Internet service | `test_unsendable_messages_are_refused` | Oversized or malformed messages, unknown recipients and full inboxes are refused | Pass |
| Internet service | `test_invalid_ids_do_not_break_the_connection[-1]` | Invalid message ids give an error and leave the connection usable | Pass |
| Internet service | `test_invalid_ids_do_not_break_the_connection[9223372036854775808]` | Invalid message ids give an error and leave the connection usable | Pass |
| Internet service | `test_invalid_ids_do_not_break_the_connection[True]` | Invalid message ids give an error and leave the connection usable | Pass |
| Internet service | `test_invalid_ids_do_not_break_the_connection[1]` | Invalid message ids give an error and leave the connection usable | Pass |
| Internet service | `test_invalid_ids_do_not_break_the_connection[None]` | Invalid message ids give an error and leave the connection usable | Pass |
| Internet service | `test_files_round_trip_and_belong_to_their_owner` | Files are encrypted on disk, download unchanged, and are private to their owner | Pass |
| Internet service | `test_file_names_cannot_leave_the_users_directory[../alice_demo/report.txt]` | Path traversal in file names is refused | Pass |
| Internet service | `test_file_names_cannot_leave_the_users_directory[..]` | Path traversal in file names is refused | Pass |
| Internet service | `test_file_names_cannot_leave_the_users_directory[/etc/passwd]` | Path traversal in file names is refused | Pass |
| Internet service | `test_file_names_cannot_leave_the_users_directory[a\b]` | Path traversal in file names is refused | Pass |
| Internet service | `test_modified_stored_file_is_rejected` | A file modified on the server's disk is rejected | Pass |
| Internet service | `test_oversized_upload_is_refused` | Files over 8 MiB are refused | Pass |
| Internet service | `test_cli_download_defaults_to_the_data_directory` | Downloads are saved in the data folder unless another path is given | Pass |
| Integration | `test_end_to_end_two_users_exchange_message` | Two users exchange a message using all modules | Pass |
| Integration | `test_server_register_login_send_fetch_and_encrypted_upload` | Live server: register, log in, send, fetch, and store an upload encrypted | Pass |

## Not covered

The suite does not test many clients at once, performance, or platforms other than the one above. Most command-line commands are tested through the functions they call, not by running the command.
