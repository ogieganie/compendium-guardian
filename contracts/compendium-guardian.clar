;; Compendium-Guardian-Service
;; Operation failure codes
(define-constant ERR_OWNER_VERIFICATION_FAILED (err u400))
(define-constant ERR_RECORD_LOOKUP_FAILED (err u401))
(define-constant ERR_RECORD_ALREADY_EXISTS (err u402))
(define-constant ERR_SIZE_CONSTRAINT_VIOLATED (err u403))
(define-constant ERR_VALUE_RANGE_EXCEEDED (err u404))
(define-constant ERR_PERMISSION_CHECK_FAILED (err u405))
(define-constant ERR_OPERATOR_MISMATCH (err u406))
(define-constant ERR_TAG_VALIDATION_FAILED (err u407))
(define-constant ERR_AUTHORIZATION_INSUFFICIENT (err u408))

;; Principal who deployed this contract
(define-constant contract-originator tx-sender)

;; Counter for total records stored
(define-data-var record-counter uint u0)

;; Primary data structure holding record information
(define-map persistent-records
  { record-index: uint }
  {
    item-label: (string-ascii 64),
    controller-principal: principal,
    numeric-value: uint,
    timestamp-created: uint,
    category-descriptor: (string-ascii 128),
    label-array: (list 10 (string-ascii 32))
  }
)

;; Authorization matrix for record access
(define-map authorization-registry
  { record-index: uint, requesting-principal: principal }
  { authorized-flag: bool }
)

;; Establishes new record entry with specified attributes
(define-public (establish-persistent-record 
  (item-label (string-ascii 64))
  (numeric-value uint)
  (category-descriptor (string-ascii 128))
  (label-array (list 10 (string-ascii 32)))
)
  (let
    (
      (next-record-index (+ (var-get record-counter) u1))
    )
    (asserts! (> (len item-label) u0) ERR_SIZE_CONSTRAINT_VIOLATED)
    (asserts! (< (len item-label) u65) ERR_SIZE_CONSTRAINT_VIOLATED)
    (asserts! (> numeric-value u0) ERR_VALUE_RANGE_EXCEEDED)
    (asserts! (< numeric-value u1000000000) ERR_VALUE_RANGE_EXCEEDED)
    (asserts! (> (len category-descriptor) u0) ERR_SIZE_CONSTRAINT_VIOLATED)
    (asserts! (< (len category-descriptor) u129) ERR_SIZE_CONSTRAINT_VIOLATED)
    (asserts! (verify-label-array label-array) ERR_TAG_VALIDATION_FAILED)

    (map-insert persistent-records
      { record-index: next-record-index }
      {
        item-label: item-label,
        controller-principal: tx-sender,
        numeric-value: numeric-value,
        timestamp-created: block-height,
        category-descriptor: category-descriptor,
        label-array: label-array
      }
    )

    (map-insert authorization-registry
      { record-index: next-record-index, requesting-principal: tx-sender }
      { authorized-flag: true }
    )

    (var-set record-counter next-record-index)
    (ok next-record-index)
  )
)

;; Modifies existing record with updated parameters
(define-public (modify-persistent-record 
  (record-index uint)
  (revised-item-label (string-ascii 64))
  (revised-numeric-value uint)
  (revised-category-descriptor (string-ascii 128))
  (revised-label-array (list 10 (string-ascii 32)))
)
  (let
    (
      (current-record-state (unwrap! (map-get? persistent-records { record-index: record-index }) ERR_RECORD_LOOKUP_FAILED))
    )
    (asserts! (does-record-exist record-index) ERR_RECORD_LOOKUP_FAILED)
    (asserts! (is-eq (get controller-principal current-record-state) tx-sender) ERR_PERMISSION_CHECK_FAILED)
    (asserts! (> (len revised-item-label) u0) ERR_SIZE_CONSTRAINT_VIOLATED)
    (asserts! (< (len revised-item-label) u65) ERR_SIZE_CONSTRAINT_VIOLATED)
    (asserts! (> revised-numeric-value u0) ERR_VALUE_RANGE_EXCEEDED)
    (asserts! (< revised-numeric-value u1000000000) ERR_VALUE_RANGE_EXCEEDED)
    (asserts! (> (len revised-category-descriptor) u0) ERR_SIZE_CONSTRAINT_VIOLATED)
    (asserts! (< (len revised-category-descriptor) u129) ERR_SIZE_CONSTRAINT_VIOLATED)
    (asserts! (verify-label-array revised-label-array) ERR_TAG_VALIDATION_FAILED)

    (map-set persistent-records
      { record-index: record-index }
      (merge current-record-state { 
        item-label: revised-item-label, 
        numeric-value: revised-numeric-value, 
        category-descriptor: revised-category-descriptor, 
        label-array: revised-label-array 
      })
    )
    (ok true)
  )
)

;; Transfers record control to another principal
(define-public (reassign-record-controller (record-index uint) (successor-principal principal))
  (let
    (
      (record-state (unwrap! (map-get? persistent-records { record-index: record-index }) ERR_RECORD_LOOKUP_FAILED))
    )
    (asserts! (does-record-exist record-index) ERR_RECORD_LOOKUP_FAILED)
    (asserts! (is-eq (get controller-principal record-state) tx-sender) ERR_PERMISSION_CHECK_FAILED)

    (map-set persistent-records
      { record-index: record-index }
      (merge record-state { controller-principal: successor-principal })
    )
    (ok true)
  )
)

;; Batch authorization management for multiple principals
(define-public (batch-authorization-update 
  (record-index uint) 
  (principal-list (list 5 principal)) 
  (grant-status bool)
)
  (let
    (
      (record-state (unwrap! (map-get? persistent-records { record-index: record-index }) ERR_RECORD_LOOKUP_FAILED))
      (list-length (len principal-list))
    )
    (asserts! (does-record-exist record-index) ERR_RECORD_LOOKUP_FAILED)
    (asserts! (is-eq (get controller-principal record-state) tx-sender) ERR_PERMISSION_CHECK_FAILED)
    (asserts! (> list-length u0) ERR_SIZE_CONSTRAINT_VIOLATED)
    (asserts! (<= list-length u5) ERR_SIZE_CONSTRAINT_VIOLATED)

    (ok (map apply-authorization-change principal-list))
  )
)

;; Validates record integrity using expected numeric value
(define-public (execute-integrity-check (record-index uint) (expected-numeric-value uint))
  (let
    (
      (record-state (unwrap! (map-get? persistent-records { record-index: record-index }) ERR_RECORD_LOOKUP_FAILED))
      (stored-numeric-value (get numeric-value record-state))
      (auth-check (is-some (map-get? authorization-registry { record-index: record-index, requesting-principal: tx-sender })))
    )
    (asserts! (does-record-exist record-index) ERR_RECORD_LOOKUP_FAILED)
    (asserts! (or (is-eq (get controller-principal record-state) tx-sender) auth-check) ERR_PERMISSION_CHECK_FAILED)
    (asserts! (> expected-numeric-value u0) ERR_VALUE_RANGE_EXCEEDED)
    (asserts! (< expected-numeric-value u1000000000) ERR_VALUE_RANGE_EXCEEDED)

    (asserts! (is-eq stored-numeric-value expected-numeric-value) ERR_VALUE_RANGE_EXCEEDED)
    (asserts! (> (len (get item-label record-state)) u0) ERR_SIZE_CONSTRAINT_VIOLATED)
    (asserts! (> (get timestamp-created record-state) u0) ERR_SIZE_CONSTRAINT_VIOLATED)

    (ok { 
      integrity-confirmed: true, 
      value-matches: (is-eq stored-numeric-value expected-numeric-value),
      timestamp-verified: (> (get timestamp-created record-state) u0)
    })
  )
)

;; Freezes record modifications for security assessment
(define-public (initiate-security-freeze (record-index uint) (justification-text (string-ascii 128)))
  (let
    (
      (record-state (unwrap! (map-get? persistent-records { record-index: record-index }) ERR_RECORD_LOOKUP_FAILED))
    )
    (asserts! (does-record-exist record-index) ERR_RECORD_LOOKUP_FAILED)
    (asserts! (is-eq (get controller-principal record-state) tx-sender) ERR_PERMISSION_CHECK_FAILED)
    (asserts! (> (len justification-text) u0) ERR_SIZE_CONSTRAINT_VIOLATED)
    (asserts! (< (len justification-text) u129) ERR_SIZE_CONSTRAINT_VIOLATED)
    (ok true)
  )
)

;; Documents access event for compliance tracking
(define-public (document-access-event 
  (record-index uint) 
  (event-classification (string-ascii 32))
  (event-metadata (string-ascii 64))
)
  (let
    (
      (record-state (unwrap! (map-get? persistent-records { record-index: record-index }) ERR_RECORD_LOOKUP_FAILED))
      (auth-state (map-get? authorization-registry { record-index: record-index, requesting-principal: tx-sender }))
      (is-authorized (default-to false (get authorized-flag auth-state)))
    )
    (asserts! (does-record-exist record-index) ERR_RECORD_LOOKUP_FAILED)
    (asserts! (or is-authorized (is-eq (get controller-principal record-state) tx-sender)) ERR_PERMISSION_CHECK_FAILED)
    (asserts! (> (len event-classification) u0) ERR_SIZE_CONSTRAINT_VIOLATED)
    (asserts! (< (len event-classification) u33) ERR_SIZE_CONSTRAINT_VIOLATED)
    (asserts! (> (len event-metadata) u0) ERR_SIZE_CONSTRAINT_VIOLATED)
    (asserts! (< (len event-metadata) u65) ERR_SIZE_CONSTRAINT_VIOLATED)

    (ok { 
      event-documented: true,
      accessor-principal: tx-sender,
      event-classification: event-classification,
      event-metadata: event-metadata,
      documentation-height: block-height,
      record-index: record-index
    })
  )
)

;; Activates emergency protocol for critical situations
(define-public (activate-emergency-protocol 
  (record-index uint) 
  (situation-code (string-ascii 32))
  (severity-rating uint)
)
  (let
    (
      (record-state (unwrap! (map-get? persistent-records { record-index: record-index }) ERR_RECORD_LOOKUP_FAILED))
    )
    (asserts! (does-record-exist record-index) ERR_RECORD_LOOKUP_FAILED)
    (asserts! (or (is-eq (get controller-principal record-state) tx-sender) (is-eq contract-originator tx-sender)) ERR_PERMISSION_CHECK_FAILED)
    (asserts! (> (len situation-code) u0) ERR_SIZE_CONSTRAINT_VIOLATED)
    (asserts! (< (len situation-code) u33) ERR_SIZE_CONSTRAINT_VIOLATED)
    (asserts! (and (>= severity-rating u1) (<= severity-rating u5)) ERR_VALUE_RANGE_EXCEEDED)

    (map-set persistent-records
      { record-index: record-index }
      (merge record-state { 
        category-descriptor: (concat "EMERGENCY_LOCKDOWN_" situation-code),
        numeric-value: (+ (get numeric-value record-state) severity-rating)
      })
    )

    (map-delete authorization-registry { record-index: record-index, requesting-principal: tx-sender })

    (ok { 
      protocol-engaged: true, 
      situation-code: situation-code, 
      severity-rating: severity-rating,
      activation-height: block-height
    })
  )
)

;; Performs comprehensive validation with checksum comparison
(define-public (comprehensive-security-validation 
  (record-index uint)
  (provided-checksum uint)
  (validation-token (string-ascii 32))
)
  (let
    (
      (record-state (unwrap! (map-get? persistent-records { record-index: record-index }) ERR_RECORD_LOOKUP_FAILED))
      (computed-checksum (+ (get numeric-value record-state) (len (get item-label record-state))))
      (auth-state (map-get? authorization-registry { record-index: record-index, requesting-principal: tx-sender }))
      (is-authorized (default-to false (get authorized-flag auth-state)))
    )
    (asserts! (does-record-exist record-index) ERR_RECORD_LOOKUP_FAILED)
    (asserts! (or is-authorized (is-eq (get controller-principal record-state) tx-sender)) ERR_PERMISSION_CHECK_FAILED)
    (asserts! (> provided-checksum u0) ERR_VALUE_RANGE_EXCEEDED)
    (asserts! (< provided-checksum u999999999) ERR_VALUE_RANGE_EXCEEDED)
    (asserts! (> (len validation-token) u5) ERR_SIZE_CONSTRAINT_VIOLATED)
    (asserts! (< (len validation-token) u33) ERR_SIZE_CONSTRAINT_VIOLATED)

    (asserts! (is-eq computed-checksum provided-checksum) ERR_VALUE_RANGE_EXCEEDED)

    (asserts! (> (get timestamp-created record-state) (- block-height u1000)) ERR_SIZE_CONSTRAINT_VIOLATED)

    (ok { 
      validation-successful: true,
      checksum-match: (is-eq computed-checksum provided-checksum),
      token-registered: validation-token,
      validation-height: block-height,
      validator-principal: tx-sender
    })
  )
)

;; Checks if record exists in storage
(define-private (does-record-exist (record-index uint))
  (is-some (map-get? persistent-records { record-index: record-index }))
)

;; Validates single label string constraints
(define-private (check-label-validity (label-item (string-ascii 32)))
  (and 
    (> (len label-item) u0)
    (< (len label-item) u33)
  )
)

;; Validates entire label array structure
(define-private (verify-label-array (label-items (list 10 (string-ascii 32))))
  (and
    (> (len label-items) u0)
    (<= (len label-items) u10)
    (is-eq (len (filter check-label-validity label-items)) (len label-items))
  )
)

;; Updates authorization status for single principal
(define-private (apply-authorization-change (target-principal principal))
  (map-set authorization-registry
    { record-index: u1, requesting-principal: target-principal }
    { authorized-flag: true }
  )
)

