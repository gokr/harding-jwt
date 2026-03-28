## ============================================================================
## Harding JWT Library
## Provides JWT (JSON Web Token) functionality for Harding
## ============================================================================

import std/[strutils, tables, times, json]
import harding/core/types
import harding/interpreter/objects
import harding/interpreter/vm
import harding/packages/package_api

import ./jwttoken

const
  BootstrapHrd = staticRead("../../lib/jwt/Bootstrap.hrd")
  JWTTokenHrd = staticRead("../../lib/jwt/JWTToken.hrd")

## ============================================================================
## Primitive Registration
## ============================================================================

proc registerJWTTokenPrimitives(interp: var Interpreter) =
  ## Register JWTToken primitives

  let jwtCls = if interp.globals[].hasKey("JWTToken"):
                 let val = interp.globals[]["JWTToken"]
                 if val.kind == vkClass: val.classVal else: nil
               else:
                 nil

  if jwtCls == nil:
    warn("JWTToken class not found")
    return

  debug("Found JWTToken class, registering primitives")

  # Mark as Nim proxy
  jwtCls.isNimProxy = true
  jwtCls.hardingType = "JWTToken"

  # Register primitive selectors
  let newMethod = createCoreMethod("primitiveJWTTokenNew")
  newMethod.setNativeImpl(jwtTokenNewImpl)
  newMethod.hasInterpreterParam = true
  jwtCls.classMethods["primitiveJWTTokenNew"] = newMethod
  jwtCls.allClassMethods["primitiveJWTTokenNew"] = newMethod

  let publicNewMethod = createCoreMethod("new")
  publicNewMethod.setNativeImpl(jwtTokenNewImpl)
  publicNewMethod.hasInterpreterParam = true
  jwtCls.classMethods["new"] = publicNewMethod
  jwtCls.allClassMethods["new"] = publicNewMethod

  # Register fromClaims:secret: primitive
  let fromClaimsMethod = createCoreMethod("primitiveJWTTokenFromClaims:secret:")
  fromClaimsMethod.setNativeImpl(jwtTokenFromClaimsImpl)
  fromClaimsMethod.hasInterpreterParam = true
  jwtCls.classMethods["primitiveJWTTokenFromClaims:secret:"] = fromClaimsMethod
  jwtCls.allClassMethods["primitiveJWTTokenFromClaims:secret:"] = fromClaimsMethod

  let publicFromClaimsMethod = createCoreMethod("fromClaims:secret:")
  publicFromClaimsMethod.setNativeImpl(jwtTokenFromClaimsImpl)
  publicFromClaimsMethod.hasInterpreterParam = true
  jwtCls.classMethods["fromClaims:secret:"] = publicFromClaimsMethod
  jwtCls.allClassMethods["fromClaims:secret:"] = publicFromClaimsMethod

  # Register fromString: primitive
  let fromStringMethod = createCoreMethod("primitiveJWTTokenFromString:")
  fromStringMethod.setNativeImpl(jwtTokenFromStringImpl)
  fromStringMethod.hasInterpreterParam = true
  jwtCls.classMethods["primitiveJWTTokenFromString:"] = fromStringMethod
  jwtCls.allClassMethods["primitiveJWTTokenFromString:"] = fromStringMethod

  let publicFromStringMethod = createCoreMethod("fromString:")
  publicFromStringMethod.setNativeImpl(jwtTokenFromStringImpl)
  publicFromStringMethod.hasInterpreterParam = true
  jwtCls.classMethods["fromString:"] = publicFromStringMethod
  jwtCls.allClassMethods["fromString:"] = publicFromStringMethod

  # Register claims primitive
  let claimsMethod = createCoreMethod("primitiveJWTTokenClaims")
  claimsMethod.setNativeImpl(jwtTokenClaimsImpl)
  claimsMethod.hasInterpreterParam = true
  jwtCls.methods["primitiveJWTTokenClaims"] = claimsMethod
  jwtCls.allMethods["primitiveJWTTokenClaims"] = claimsMethod

  let publicClaimsMethod = createCoreMethod("claims")
  publicClaimsMethod.setNativeImpl(jwtTokenClaimsImpl)
  publicClaimsMethod.hasInterpreterParam = true
  jwtCls.methods["claims"] = publicClaimsMethod
  jwtCls.allMethods["claims"] = publicClaimsMethod

  # Register header primitive
  let headerMethod = createCoreMethod("primitiveJWTTokenHeader")
  headerMethod.setNativeImpl(jwtTokenHeaderImpl)
  headerMethod.hasInterpreterParam = true
  jwtCls.methods["primitiveJWTTokenHeader"] = headerMethod
  jwtCls.allMethods["primitiveJWTTokenHeader"] = headerMethod

  let publicHeaderMethod = createCoreMethod("header")
  publicHeaderMethod.setNativeImpl(jwtTokenHeaderImpl)
  publicHeaderMethod.hasInterpreterParam = true
  jwtCls.methods["header"] = publicHeaderMethod
  jwtCls.allMethods["header"] = publicHeaderMethod

  # Register verifySecret:algorithm: primitive
  let verifyMethod = createCoreMethod("primitiveJWTTokenVerifySecret:algorithm:")
  verifyMethod.setNativeImpl(jwtTokenVerifyImpl)
  verifyMethod.hasInterpreterParam = true
  jwtCls.methods["primitiveJWTTokenVerifySecret:algorithm:"] = verifyMethod
  jwtCls.allMethods["primitiveJWTTokenVerifySecret:algorithm:"] = verifyMethod

  let publicVerifyMethod = createCoreMethod("verifySecret:algorithm:")
  publicVerifyMethod.setNativeImpl(jwtTokenVerifyImpl)
  publicVerifyMethod.hasInterpreterParam = true
  jwtCls.methods["verifySecret:algorithm:"] = publicVerifyMethod
  jwtCls.allMethods["verifySecret:algorithm:"] = publicVerifyMethod

  # Register isExpired primitive
  let expiredMethod = createCoreMethod("primitiveJWTTokenIsExpired")
  expiredMethod.setNativeImpl(jwtTokenIsExpiredImpl)
  expiredMethod.hasInterpreterParam = true
  jwtCls.methods["primitiveJWTTokenIsExpired"] = expiredMethod
  jwtCls.allMethods["primitiveJWTTokenIsExpired"] = expiredMethod

  let publicExpiredMethod = createCoreMethod("isExpired")
  publicExpiredMethod.setNativeImpl(jwtTokenIsExpiredImpl)
  publicExpiredMethod.hasInterpreterParam = true
  jwtCls.methods["isExpired"] = publicExpiredMethod
  jwtCls.allMethods["isExpired"] = publicExpiredMethod

  # Register toString primitive
  let toStringMethod = createCoreMethod("primitiveJWTTokenToString")
  toStringMethod.setNativeImpl(jwtTokenToStringImpl)
  toStringMethod.hasInterpreterParam = true
  jwtCls.methods["primitiveJWTTokenToString"] = toStringMethod
  jwtCls.allMethods["primitiveJWTTokenToString"] = toStringMethod

  let publicToStringMethod = createCoreMethod("toString")
  publicToStringMethod.setNativeImpl(jwtTokenToStringImpl)
  publicToStringMethod.hasInterpreterParam = true
  jwtCls.methods["toString"] = publicToStringMethod
  jwtCls.allMethods["toString"] = publicToStringMethod

  debug("Registered JWTToken primitives")
  
  # Force rebuild of method tables
  jwtCls.methodsDirty = true
  jwtCls.version += 1
  invalidateSubclasses(jwtCls)

proc registerJWTPrimitives(interp: var Interpreter) {.nimcall.} =
  ## Register all JWT primitives with Harding
  registerJWTTokenPrimitives(interp)

## ============================================================================
## Package Installation
## ============================================================================

proc installJWT*(interp: var Interpreter) =
  ## Install the JWT package into Harding

  let spec = HardingPackageSpec(
    name: "JWT",
    version: "0.1.0",
    bootstrapPath: "lib/jwt/Bootstrap.hrd",
    sources: @[
      (path: "lib/jwt/Bootstrap.hrd", source: BootstrapHrd),
      (path: "lib/jwt/JWTToken.hrd", source: JWTTokenHrd)
    ],
    registerPrimitives: registerJWTPrimitives
  )

  discard installPackage(interp, spec)
  debug("JWT package installed")
