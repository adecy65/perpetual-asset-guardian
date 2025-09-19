;; perpetual-asset-guardian-engine
;; Implements cryptographic validation protocols and maintains immutable ownership records across the blockchain network

;; -----------------------------
;; System Configuration Parameters
;; -----------------------------

;; Operational status indicators for transaction processing
(define-constant ERR-ASSET-NOT-FOUND (err u301))
(define-constant ERR-INVALID-TARGET-ADDRESS (err u306))
(define-constant ERR-UNAUTHORIZED-ACCESS (err u307))
(define-constant ERR-INSUFFICIENT-PRIVILEGES (err u308))
(define-constant ERR-DUPLICATE-ASSET-ID (err u302))
(define-constant ERR-VALUE-OUT-OF-RANGE (err u304))
(define-constant ERR-PERMISSION-DENIED (err u305))
(define-constant ERR-MALFORMED-INPUT-DATA (err u303))

;; Primary system administrator established during contract initialization
(define-constant PROTOCOL-OWNER tx-sender)

;; -----------------------------
;; Persistent Storage Infrastructure
;; -----------------------------

;; Global asset counter for sequential identifier generation
(define-data-var total-registered-assets uint u0)

;; Access control matrix for asset visibility permissions
(define-map access-control-registry
  { asset-id: uint, viewer-address: principal }
  { access-granted: bool }
)

;; Core asset information repository with comprehensive metadata storage
(define-map digital-asset-vault
  { asset-id: uint }
  {
    asset-name: (string-ascii 64),
    current-owner: principal,
    asset-value: uint,
    creation-timestamp: uint,
    description-text: (string-ascii 128),
    category-tags: (list 10 (string-ascii 32))
  }
)

;; -----------------------------
;; Internal Validation Functions
;; -----------------------------

;; Determines if specified asset exists within the vault system
(define-private (asset-record-exists? (target-asset-id uint))
  (is-some (map-get? digital-asset-vault { asset-id: target-asset-id }))
)

;; Validates individual category tag formatting requirements
(define-private (validate-category-tag? (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

;; Comprehensive validation for complete category tag collections
(define-private (validate-all-category-tags? (tag-collection (list 10 (string-ascii 32))))
  (and
    (> (len tag-collection) u0)
    (<= (len tag-collection) u10)
    (is-eq (len (filter validate-category-tag? tag-collection)) (len tag-collection))
  )
)

;; String length boundary validation utility
(define-private (check-string-length-constraints (input-string (string-ascii 64)) (min-chars uint) (max-chars uint))
  (and 
    (>= (len input-string) min-chars)
    (<= (len input-string) max-chars)
  )
)

;; Ownership verification for asset management operations
(define-private (verify-asset-ownership? (target-asset-id uint) (potential-owner principal))
  (match (map-get? digital-asset-vault { asset-id: target-asset-id })
    asset-record (is-eq (get current-owner asset-record) potential-owner)
    false
  )
)

;; Asset value extraction from vault storage
(define-private (get-asset-valuation (target-asset-id uint))
  (default-to u0 
    (get asset-value 
      (map-get? digital-asset-vault { asset-id: target-asset-id })
    )
  )
)

;; Sequential asset ID generation with atomic increment
(define-private (increment-asset-counter)
  (let ((current-count (var-get total-registered-assets)))
    (var-set total-registered-assets (+ current-count u1))
    (ok current-count)
  )
)

;; -----------------------------
;; Public Interface Functions
;; -----------------------------

;; Creates new digital asset entry with comprehensive validation
(define-public (create-new-asset (asset-name (string-ascii 64)) (asset-value uint) (description-text (string-ascii 128)) (category-tags (list 10 (string-ascii 32))))
  (let
    (
      (next-asset-id (+ (var-get total-registered-assets) u1))
    )
    ;; Input parameter validation sequence
    (asserts! (and (> (len asset-name) u0) (< (len asset-name) u65)) ERR-MALFORMED-INPUT-DATA)
    (asserts! (and (> asset-value u0) (< asset-value u1000000000)) ERR-VALUE-OUT-OF-RANGE)
    (asserts! (and (> (len description-text) u0) (< (len description-text) u129)) ERR-MALFORMED-INPUT-DATA)
    (asserts! (validate-all-category-tags? category-tags) ERR-MALFORMED-INPUT-DATA)

    ;; Store asset record in vault
    (map-insert digital-asset-vault
      { asset-id: next-asset-id }
      {
        asset-name: asset-name,
        current-owner: tx-sender,
        asset-value: asset-value,
        creation-timestamp: block-height,
        description-text: description-text,
        category-tags: category-tags
      }
    )

    ;; Grant initial access permission to asset creator
    (map-insert access-control-registry
      { asset-id: next-asset-id, viewer-address: tx-sender }
      { access-granted: true }
    )

    ;; Update global asset counter
    (var-set total-registered-assets next-asset-id)
    (ok next-asset-id)
  )
)

;; Retrieves asset description from vault storage
(define-public (retrieve-asset-description (target-asset-id uint))
  (let
    (
      (asset-data (unwrap! (map-get? digital-asset-vault { asset-id: target-asset-id }) ERR-ASSET-NOT-FOUND))
    )
    (ok (get description-text asset-data))
  )
)

;; Checks viewer access permissions for specified asset
(define-public (check-viewer-permissions (target-asset-id uint) (viewer-address principal))
  (let
    (
      (permission-record (map-get? access-control-registry { asset-id: target-asset-id, viewer-address: viewer-address }))
    )
    (ok (is-some permission-record))
  )
)

;; Counts category tags associated with asset
(define-public (count-asset-categories (target-asset-id uint))
  (let
    (
      (asset-data (unwrap! (map-get? digital-asset-vault { asset-id: target-asset-id }) ERR-ASSET-NOT-FOUND))
    )
    (ok (len (get category-tags asset-data)))
  )
)

;; Validates asset name formatting compliance
(define-public (verify-name-format (name-input (string-ascii 64)))
  (ok (and (> (len name-input) u0) (<= (len name-input) u64)))
)

;; Transfers asset ownership to new principal
(define-public (transfer-asset-ownership (target-asset-id uint) (new-owner-address principal))
  (let
    (
      (asset-data (unwrap! (map-get? digital-asset-vault { asset-id: target-asset-id }) ERR-ASSET-NOT-FOUND))
    )
    (asserts! (asset-record-exists? target-asset-id) ERR-ASSET-NOT-FOUND)
    (asserts! (is-eq (get current-owner asset-data) tx-sender) ERR-PERMISSION-DENIED)

    ;; Update ownership record in vault
    (map-set digital-asset-vault
      { asset-id: target-asset-id }
      (merge asset-data { current-owner: new-owner-address })
    )
    (ok true)
  )
)

;; Updates existing asset record with new parameters
(define-public (modify-asset-record (target-asset-id uint) (updated-name (string-ascii 64)) (updated-value uint) (updated-description (string-ascii 128)) (updated-categories (list 10 (string-ascii 32))))
  (let
    (
      (asset-data (unwrap! (map-get? digital-asset-vault { asset-id: target-asset-id }) ERR-ASSET-NOT-FOUND))
    )
    ;; Authorization and validation checks
    (asserts! (asset-record-exists? target-asset-id) ERR-ASSET-NOT-FOUND)
    (asserts! (is-eq (get current-owner asset-data) tx-sender) ERR-PERMISSION-DENIED)
    (asserts! (and (> (len updated-name) u0) (< (len updated-name) u65)) ERR-MALFORMED-INPUT-DATA)
    (asserts! (and (> updated-value u0) (< updated-value u1000000000)) ERR-VALUE-OUT-OF-RANGE)
    (asserts! (and (> (len updated-description) u0) (< (len updated-description) u129)) ERR-MALFORMED-INPUT-DATA)
    (asserts! (validate-all-category-tags? updated-categories) ERR-MALFORMED-INPUT-DATA)

    ;; Apply updates to vault record
    (map-set digital-asset-vault
      { asset-id: target-asset-id }
      (merge asset-data { 
        asset-name: updated-name, 
        asset-value: updated-value, 
        description-text: updated-description, 
        category-tags: updated-categories 
      })
    )
    (ok true)
  )
)

;; Permanently removes asset from vault system
(define-public (delete-asset-record (target-asset-id uint))
  (let
    (
      (asset-data (unwrap! (map-get? digital-asset-vault { asset-id: target-asset-id }) ERR-ASSET-NOT-FOUND))
    )
    (asserts! (asset-record-exists? target-asset-id) ERR-ASSET-NOT-FOUND)
    (asserts! (is-eq (get current-owner asset-data) tx-sender) ERR-PERMISSION-DENIED)

    ;; Remove asset record from vault storage
    (map-delete digital-asset-vault { asset-id: target-asset-id })
    (ok true)
  )
)

