;; Quantum-Resistant Payment System
;; Uses cryptographic commitments, time-based expiration, and multi-sig for quantum resistance

;; Error constants
(define-constant ERR-UNAUTHORIZED (err u100))
(define-constant ERR-PAYMENT-NOT-FOUND (err u101))
(define-constant ERR-PAYMENT-EXPIRED (err u102))
(define-constant ERR-PAYMENT-ALREADY-CLAIMED (err u103))
(define-constant ERR-INVALID-COMMITMENT (err u104))
(define-constant ERR-INSUFFICIENT-SIGNERS (err u105))
(define-constant ERR-INVALID-NONCE (err u106))
(define-constant ERR-REPLAY-ATTACK (err u107))

;; Contract owner
(define-constant CONTRACT-OWNER tx-sender)

;; Payment states
(define-constant PAYMENT-PENDING u0)
(define-constant PAYMENT-CLAIMED u1)
(define-constant PAYMENT-EXPIRED u2)

;; Quantum-resistant payment structure
(define-map payments
    { payment-id: uint }
    {
        sender: principal,
        recipient: principal,
        amount: uint,
        commitment-hash: (buff 32),
        expiry-time: uint,
        status: uint,
        required-signatures: uint,
        signature-count: uint,
        nonce: uint
    }
)

;; Multi-signature approvals for quantum resistance
(define-map payment-signatures
    { payment-id: uint, signer: principal }
    { signature-hash: (buff 32), timestamp: uint }
)

;; Authorized signers for quantum-resistant verification
(define-map authorized-signers
    { signer: principal }
    { is-active: bool, added-at: uint }
)

;; Nonce tracking to prevent replay attacks
(define-map user-nonces
    { user: principal }
    { current-nonce: uint }
)

;; Global payment counter
(define-data-var payment-counter uint u0)

;; Minimum required signatures for quantum resistance
(define-data-var min-signatures uint u3)

;; Time window for payment expiration (in seconds)
(define-data-var payment-expiry-window uint u86400) ;; 24 hours

;; Global timestamp counter for time simulation
(define-data-var timestamp-counter uint u0)

;; Initialize authorized signers (would be set by contract deployer)
(map-set authorized-signers { signer: CONTRACT-OWNER } { is-active: true, added-at: u0 })

;; Function to get simulated timestamp
(define-private (get-timestamp)
    (let ((current-ts (var-get timestamp-counter)))
        (var-set timestamp-counter (+ current-ts u1))
        current-ts
    )
)

;; Function to add authorized signer (only contract owner)
(define-public (add-authorized-signer (signer principal))
    (begin
        (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-UNAUTHORIZED)
        (ok (map-set authorized-signers 
            { signer: signer } 
            { is-active: true, added-at: (get-timestamp) }
        ))
    )
)

;; Function to remove authorized signer
(define-public (remove-authorized-signer (signer principal))
    (begin
        (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-UNAUTHORIZED)
        (ok (map-set authorized-signers 
            { signer: signer } 
            { is-active: false, added-at: u0 }
        ))
    )
)

;; Check if signer is authorized
(define-read-only (is-authorized-signer (signer principal))
    (match (map-get? authorized-signers { signer: signer })
        signer-data (get is-active signer-data)
        false
    )
)

;; Get current nonce for a user
(define-read-only (get-user-nonce (user principal))
    (match (map-get? user-nonces { user: user })
        nonce-data (get current-nonce nonce-data)
        u0
    )
)

;; Increment user nonce
(define-private (increment-nonce (user principal))
    (let ((current-nonce (get-user-nonce user)))
        (map-set user-nonces 
            { user: user } 
            { current-nonce: (+ current-nonce u1) }
        )
    )
)

;; Create quantum-resistant commitment hash
(define-private (create-commitment (secret (buff 32)) (amount uint) (recipient principal) (nonce uint))
    (let (
        (amount-buff (unwrap-panic (to-consensus-buff? amount)))
        (recipient-buff (unwrap-panic (to-consensus-buff? recipient)))
        (nonce-buff (unwrap-panic (to-consensus-buff? nonce)))
        (temp-concat1 (concat secret amount-buff))
        (temp-concat2 (concat temp-concat1 recipient-buff))
        (final-concat (concat temp-concat2 nonce-buff))
    )
        (sha256 final-concat)
    )
)

;; Create a quantum-resistant payment
(define-public (create-payment 
    (recipient principal) 
    (amount uint) 
    (commitment-hash (buff 32))
    (required-sigs uint)
    (nonce uint)
)
    (let (
        (payment-id (+ (var-get payment-counter) u1))
        (current-time (get-timestamp))
        (expiry-time (+ current-time (var-get payment-expiry-window)))
        (expected-nonce (get-user-nonce tx-sender))
    )
        ;; Verify nonce to prevent replay attacks
        (asserts! (is-eq nonce expected-nonce) ERR-INVALID-NONCE)
        
        ;; Validate required signatures
        (asserts! (>= required-sigs (var-get min-signatures)) ERR-INSUFFICIENT-SIGNERS)
        
        ;; Transfer STX to contract for escrow
        (try! (stx-transfer? amount tx-sender (as-contract tx-sender)))
        
        ;; Create payment record
        (map-set payments
            { payment-id: payment-id }
            {
                sender: tx-sender,
                recipient: recipient,
                amount: amount,
                commitment-hash: commitment-hash,
                expiry-time: expiry-time,
                status: PAYMENT-PENDING,
                required-signatures: required-sigs,
                signature-count: u0,
                nonce: nonce
            }
        )
        
        ;; Increment counters
        (var-set payment-counter payment-id)
        (increment-nonce tx-sender)
        
        (ok payment-id)
    )
)

;; Add signature to payment (quantum-resistant multi-sig)
(define-public (add-payment-signature (payment-id uint) (signature-hash (buff 32)))
    (let (
        (payment (unwrap! (map-get? payments { payment-id: payment-id }) ERR-PAYMENT-NOT-FOUND))
        (current-time (get-timestamp))
        (existing-sig (map-get? payment-signatures { payment-id: payment-id, signer: tx-sender }))
    )
        ;; Verify signer is authorized
        (asserts! (is-authorized-signer tx-sender) ERR-UNAUTHORIZED)
        
        ;; Check payment hasn't expired
        (asserts! (< current-time (get expiry-time payment)) ERR-PAYMENT-EXPIRED)
        
        ;; Check payment is still pending
        (asserts! (is-eq (get status payment) PAYMENT-PENDING) ERR-PAYMENT-ALREADY-CLAIMED)
        
        ;; Add signature if not already signed by this signer
        (if (is-none existing-sig)
            (begin
                (map-set payment-signatures
                    { payment-id: payment-id, signer: tx-sender }
                    { signature-hash: signature-hash, timestamp: current-time }
                )
                ;; Update signature count
                (map-set payments
                    { payment-id: payment-id }
                    (merge payment { signature-count: (+ (get signature-count payment) u1) })
                )
                (ok true)
            )
            (ok false) ;; Already signed
        )
    )
)

;; Claim payment with quantum-resistant verification
(define-public (claim-payment 
    (payment-id uint) 
    (secret (buff 32))
)
    (let (
        (payment (unwrap! (map-get? payments { payment-id: payment-id }) ERR-PAYMENT-NOT-FOUND))
        (current-time (get-timestamp))
        (expected-commitment (create-commitment 
            secret 
            (get amount payment) 
            (get recipient payment)
            (get nonce payment)
        ))
    )
        ;; Verify caller is recipient
        (asserts! (is-eq tx-sender (get recipient payment)) ERR-UNAUTHORIZED)
        
        ;; Check payment hasn't expired
        (asserts! (< current-time (get expiry-time payment)) ERR-PAYMENT-EXPIRED)
        
        ;; Check payment is still pending
        (asserts! (is-eq (get status payment) PAYMENT-PENDING) ERR-PAYMENT-ALREADY-CLAIMED)
        
        ;; Verify commitment
        (asserts! (is-eq (get commitment-hash payment) expected-commitment) ERR-INVALID-COMMITMENT)
        
        ;; Verify sufficient signatures for quantum resistance
        (asserts! (>= (get signature-count payment) (get required-signatures payment)) ERR-INSUFFICIENT-SIGNERS)
        
        ;; Transfer payment to recipient
        (try! (as-contract (stx-transfer? (get amount payment) tx-sender (get recipient payment))))
        
        ;; Update payment status
        (map-set payments
            { payment-id: payment-id }
            (merge payment { status: PAYMENT-CLAIMED })
        )
        
        (ok (get amount payment))
    )
)

;; Refund expired payment
(define-public (refund-expired-payment (payment-id uint))
    (let (
        (payment (unwrap! (map-get? payments { payment-id: payment-id }) ERR-PAYMENT-NOT-FOUND))
        (current-time (get-timestamp))
    )
        ;; Verify caller is sender
        (asserts! (is-eq tx-sender (get sender payment)) ERR-UNAUTHORIZED)
        
        ;; Check payment has expired
        (asserts! (> current-time (get expiry-time payment)) ERR-PAYMENT-EXPIRED)
        
        ;; Check payment is still pending
        (asserts! (is-eq (get status payment) PAYMENT-PENDING) ERR-PAYMENT-ALREADY-CLAIMED)
        
        ;; Transfer payment back to sender
        (try! (as-contract (stx-transfer? (get amount payment) tx-sender (get sender payment))))
        
        ;; Update payment status
        (map-set payments
            { payment-id: payment-id }
            (merge payment { status: PAYMENT-EXPIRED })
        )
        
        (ok (get amount payment))
    )
)

;; Read-only functions

(define-read-only (get-payment (payment-id uint))
    (map-get? payments { payment-id: payment-id })
)

(define-read-only (get-payment-signature (payment-id uint) (signer principal))
    (map-get? payment-signatures { payment-id: payment-id, signer: signer })
)

(define-read-only (get-current-time)
    (var-get timestamp-counter)
)

(define-read-only (get-payment-count)
    (var-get payment-counter)
)

(define-read-only (get-min-signatures)
    (var-get min-signatures)
)

;; Administrative functions

(define-public (set-min-signatures (new-min uint))
    (begin
        (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-UNAUTHORIZED)
        (var-set min-signatures new-min)
        (ok true)
    )
)

(define-public (set-expiry-window (new-window uint))
    (begin
        (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-UNAUTHORIZED)
        (var-set payment-expiry-window new-window)
        (ok true)
    )
)

;; Emergency functions (quantum-resistant governance)

(define-public (emergency-pause-payment (payment-id uint))
    (begin
        (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-UNAUTHORIZED)
        (let ((payment (unwrap! (map-get? payments { payment-id: payment-id }) ERR-PAYMENT-NOT-FOUND)))
            (map-set payments
                { payment-id: payment-id }
                (merge payment { status: PAYMENT-EXPIRED })
            )
            (ok true)
        )
    )
)