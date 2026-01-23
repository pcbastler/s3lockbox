package types

import "encoding/xml"

// LifecycleConfiguration represents an S3 bucket lifecycle configuration.
type LifecycleConfiguration struct {
	XMLName xml.Name        `xml:"LifecycleConfiguration"`
	Rules   []LifecycleRule `xml:"Rule"`
}

// LifecycleRule represents a single lifecycle rule.
type LifecycleRule struct {
	ID         string               `xml:"ID,omitempty"`
	Status     string               `xml:"Status"` // "Enabled" or "Disabled"
	Filter     *LifecycleFilter     `xml:"Filter,omitempty"`
	Expiration *LifecycleExpiration `xml:"Expiration,omitempty"`
	Transition *LifecycleTransition `xml:"Transition,omitempty"`

	// Legacy prefix (deprecated but still supported)
	Prefix string `xml:"Prefix,omitempty"`

	// AbortIncompleteMultipartUpload specifies when to abort incomplete multipart uploads
	AbortIncompleteMultipartUpload *AbortIncompleteMultipartUpload `xml:"AbortIncompleteMultipartUpload,omitempty"`

	// NoncurrentVersionExpiration for versioned buckets
	NoncurrentVersionExpiration *NoncurrentVersionExpiration `xml:"NoncurrentVersionExpiration,omitempty"`
}

// LifecycleFilter specifies which objects a rule applies to.
type LifecycleFilter struct {
	Prefix string         `xml:"Prefix,omitempty"`
	Tag    *LifecycleTag  `xml:"Tag,omitempty"`
	And    *LifecycleAnd  `xml:"And,omitempty"`
}

// LifecycleTag represents a key-value tag filter.
type LifecycleTag struct {
	Key   string `xml:"Key"`
	Value string `xml:"Value"`
}

// LifecycleAnd combines multiple filter conditions.
type LifecycleAnd struct {
	Prefix string          `xml:"Prefix,omitempty"`
	Tags   []LifecycleTag  `xml:"Tag,omitempty"`
}

// LifecycleExpiration specifies when objects expire.
type LifecycleExpiration struct {
	Days                      int    `xml:"Days,omitempty"`
	Date                      string `xml:"Date,omitempty"`
	ExpiredObjectDeleteMarker bool   `xml:"ExpiredObjectDeleteMarker,omitempty"`
}

// LifecycleTransition specifies when objects transition to another storage class.
type LifecycleTransition struct {
	Days         int    `xml:"Days,omitempty"`
	Date         string `xml:"Date,omitempty"`
	StorageClass string `xml:"StorageClass"`
}

// AbortIncompleteMultipartUpload specifies when to abort incomplete multipart uploads.
type AbortIncompleteMultipartUpload struct {
	DaysAfterInitiation int `xml:"DaysAfterInitiation"`
}

// NoncurrentVersionExpiration specifies when noncurrent object versions expire.
type NoncurrentVersionExpiration struct {
	NoncurrentDays int `xml:"NoncurrentDays"`
}
