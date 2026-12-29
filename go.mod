module kitsune.go

go 1.23.4

require (
	github.com/hirochachacha/go-smb2 v1.1.0
	github.com/jlaffaye/ftp v0.2.4
)

require (
	github.com/geoffgarside/ber v1.1.0 // indirect
	golang.org/x/crypto v0.0.0-20200728195943-123391ffb6de // indirect
)

replace github.com/hirochachacha/go-smb2 => ./third_party/go-smb2
