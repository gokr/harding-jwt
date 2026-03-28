# harding-jwt

JWT (JSON Web Token) wrapper for Harding - provides JWT functionality via the [nim-jwt](https://github.com/yglukhov/nim-jwt) library.

## Features

- Create and sign JWT tokens with HMAC (HS256/384/512) and RSA (RS256/384/512)
- Verify JWT signatures
- Parse existing JWT tokens
- Check token expiration
- Access claims and headers
- Compatible with Google OAuth2 (RS256 support)

## Installation

Install nim-jwt package:
```bash
nimble install jwt
```

Then clone this repository into your Harding external libraries directory:
```bash
cd /path/to/harding/external
git clone https://github.com/gokr/harding-jwt.git
cd harding-jwt
```

## Usage

### Creating a JWT Token

```harding
Harding load: "lib/jwt/Bootstrap.hrd".

# Create claims
cclaims := #{
    "sub" -> "1234567890",
    "name" -> "John Doe",
    "email" -> "john@example.com",
    "iat" -> (DateAndTime now asUnixTime),
    "exp" -> ((DateAndTime now asUnixTime) + 3600)
}.

# Create and sign token
token := JWTToken fromClaims: claims secret: "your-secret-key".

"Token: " print. token toString print.
```

### Verifying a JWT Token

```harding
# Parse token from string
parsedToken := JWTToken fromString: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...".

# Verify signature
isValid := parsedToken verifySecret: "your-secret-key" algorithm: #HS256.

"Valid: " print. isValid printString print.

# Check expiration
isExpired := parsedToken isExpired.
"Expired: " print. isExpired printString print.
```

### Accessing Claims

```harding
token := JWTToken fromString: tokenString.

# Get all claims as a table
claims := token claims.
"Subject: " print. (claims at: "sub") print.
"Email: " print. (claims at: "email") print.

# Get header
header := token header.
"Algorithm: " print. (header at: "alg") print.
```

## API Reference

### JWTToken Class

#### Class Methods

- `JWTToken class>>new` - Create empty token instance
- `JWTToken class>>fromClaims: claims secret: secret` - Create and sign a token from claims table
- `JWTToken class>>fromString: tokenString` - Parse a JWT token string

#### Instance Methods

- `token claims` - Get claims as a table
- `token header` - Get header as a table
- `token verifySecret: secret algorithm: algorithm` - Verify token signature
- `token isExpired` - Check if token is expired
- `token toString` - Get the JWT string representation

#### Algorithm Constants

- `JWTToken HS256` - HMAC with SHA-256
- `JWTToken HS384` - HMAC with SHA-384
- `JWTToken HS512` - HMAC with SHA-512
- `JWTToken RS256` - RSA with SHA-256 (for Google OAuth)
- `JWTToken RS384` - RSA with SHA-384
- `JWTToken RS512` - RSA with SHA-512

## Requirements

- Nim >= 2.0.0
- Harding >= 0.6.0
- nim-jwt

## License

MIT License - See LICENSE file for details.

## Credits

This wrapper uses the [nim-jwt](https://github.com/yglukhov/nim-jwt) library by yglukhov.
