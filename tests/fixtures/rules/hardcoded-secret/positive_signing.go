package tokens

import "github.com/golang-jwt/jwt/v5"

// A literal where a function takes the secret.
func Issue(id string) (string, error) {
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"sub": id})
	return token.SignedString([]byte("tokens-signing-secret"))
}
