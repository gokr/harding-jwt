## ============================================================================
## JWT Token Primitives
## Native implementation for JWTToken class using nim-jwt
## ============================================================================

import std/[json, times, strutils, tables]
import jwt
import harding/core/types
import harding/interpreter/objects

# Convert NodeValue to JsonNode
proc nodeToJson*(val: NodeValue): JsonNode =
  case val.kind
  of vkNil:
    return newJNull()
  of vkBool:
    return newJBool(val.boolVal)
  of vkInt:
    return newJInt(val.intVal)
  of vkFloat:
    return newJFloat(val.floatVal)
  of vkString:
    return newJString(val.strVal)
  of vkSymbol:
    return newJString(val.symVal)
  of vkTable:
    result = newJObject()
    for key, value in val.tableVal.pairs:
      if key.kind == vkString:
        result[key.strVal] = nodeToJson(value)
      else:
        result[$key] = nodeToJson(value)
  of vkArray:
    result = newJArray()
    for item in val.arrayVal:
      result.add(nodeToJson(item))
  else:
    return newJNull()

# Convert JsonNode to NodeValue
proc jsonToNode*(json: JsonNode): NodeValue =
  case json.kind
  of JNull:
    return nilValue()
  of JBool:
    return json.getBool().toValue()
  of JInt:
    return json.getInt().toValue()
  of JFloat:
    return json.getFloat().toValue()
  of JString:
    return json.getStr().toValue()
  of JObject:
    var table = initTable[NodeValue, NodeValue]()
    for key, value in json.pairs:
      table[key.toValue()] = jsonToNode(value)
    return table.toValue()
  of JArray:
    var arr = newSeq[NodeValue]()
    for item in json.items:
      arr.add(jsonToNode(item))
    return arr.toValue()

type
  JWTTokenData = object
    token: JWT
    tokenString: string
    secret: string
    algorithm: string

# Map Harding algorithm symbols to nim-jwt algorithms
proc getAlgorithm(alg: string): SignatureAlgorithm =
  case alg
  of "HS256": return HS256
  of "HS384": return HS384
  of "HS512": return HS512
  of "RS256": return RS256
  of "RS384": return RS384
  of "RS512": return RS512
  else: return HS256

proc jwtTokenNewImpl*(interp: var Interpreter, self: Instance,
                       args: seq[NodeValue]): NodeValue {.nimcall.} =
  ## Create a new JWT token instance
  ## JWTToken class>>new

  # Create a new instance
  let objectCls = interp.globals[]["Object"]
  if objectCls.kind != vkClass:
    return nilValue()

  let jwtClsVal = interp.globals[]["JWTToken"]
  if jwtClsVal.kind != vkClass:
    return nilValue()

  let jwtCls = jwtClsVal.classVal
  let instance = newInstance(jwtCls)

  # Initialize with empty token
  var tokenData = JWTTokenData(
    tokenString: "",
    secret: "",
    algorithm: "HS256"
  )

  # Store in nimValue as raw pointer
  var dataPtr = create(JWTTokenData)
  dataPtr[] = tokenData
  instance.nimValue = cast[pointer](dataPtr)
  instance.isNimProxy = true

  return instance.toValue()

proc jwtTokenFromClaimsImpl*(interp: var Interpreter, self: Instance,
                            args: seq[NodeValue]): NodeValue {.nimcall.} =
  ## Create JWT from claims and secret
  ## JWTToken fromClaims: claimsDict secret: secret

  if args.len < 2:
    return nilValue()

  let claimsDict = args[0]
  let secret = args[1].toString()

  if claimsDict.kind != vkTable:
    return nilValue()

  try:
    # Build JWT from claims
    var claims = newJObject()
    for key, value in claimsDict.tableVal.pairs:
      let keyStr = if key.kind == vkString: key.strVal elif key.kind == vkSymbol: key.symVal else: $key
      claims[keyStr] = value.nodeToJson()

    # Create header
    let header = %*{
      "alg": "HS256",
      "typ": "JWT"
    }

    # Create JWT
    var token = toJWT(%*{
      "header": header,
      "claims": claims
    })

    # Sign the token
    token.sign(secret)

    # Create instance
    let objectCls = interp.globals[]["Object"]
    if objectCls.kind != vkClass:
      return nilValue()

    let jwtClsVal = interp.globals[]["JWTToken"]
    if jwtClsVal.kind != vkClass:
      return nilValue()

    let jwtCls = jwtClsVal.classVal
    let instance = newInstance(jwtCls)

    var tokenData = JWTTokenData(
      token: token,
      tokenString: $token,
      secret: secret,
      algorithm: "HS256"
    )

    var dataPtr = create(JWTTokenData)
    dataPtr[] = tokenData
    instance.nimValue = cast[pointer](dataPtr)
    instance.isNimProxy = true

    return instance.toValue()

  except:
    return nilValue()

proc jwtTokenFromStringImpl*(interp: var Interpreter, self: Instance,
                            args: seq[NodeValue]): NodeValue {.nimcall.} =
  ## Parse JWT from string
  ## JWTToken fromString: tokenString

  if args.len < 1:
    return nilValue()

  let tokenString = args[0].toString()

  try:
    let token = tokenString.toJWT()

    # Create instance
    let objectCls = interp.globals[]["Object"]
    if objectCls.kind != vkClass:
      return nilValue()

    let jwtClsVal = interp.globals[]["JWTToken"]
    if jwtClsVal.kind != vkClass:
      return nilValue()

    let jwtCls = jwtClsVal.classVal
    let instance = newInstance(jwtCls)

    var tokenData = JWTTokenData(
      token: token,
      tokenString: tokenString,
      secret: "",
      algorithm: ""
    )

    var dataPtr = create(JWTTokenData)
    dataPtr[] = tokenData
    instance.nimValue = cast[pointer](dataPtr)
    instance.isNimProxy = true

    return instance.toValue()

  except:
    return nilValue()

proc jwtTokenClaimsImpl*(interp: var Interpreter, self: Instance,
                         args: seq[NodeValue]): NodeValue {.nimcall.} =
  ## Get the claims from the JWT
  ## token claims

  if not self.isNimProxy or self.nimValue == nil:
    return nilValue()

  let dataPtr = cast[ptr JWTTokenData](self.nimValue)

  try:
    var table = initTable[NodeValue, NodeValue]()
    
    for key, value in dataPtr.token.claims.pairs:
      table[key.toValue()] = value.node.jsonToNode()
    
    return table.toValue()
  except:
    return nilValue()

proc jwtTokenHeaderImpl*(interp: var Interpreter, self: Instance,
                        args: seq[NodeValue]): NodeValue {.nimcall.} =
  ## Get the header from the JWT
  ## token header

  if not self.isNimProxy or self.nimValue == nil:
    return nilValue()

  let dataPtr = cast[ptr JWTTokenData](self.nimValue)

  try:
    var table = initTable[NodeValue, NodeValue]()
    
    # header is a JsonNode, iterate over its fields
    if dataPtr.token.header.kind == JObject:
      for key, value in dataPtr.token.header.pairs:
        table[key.toValue()] = value.jsonToNode()
    
    return table.toValue()
  except:
    return nilValue()

proc jwtTokenVerifyImpl*(interp: var Interpreter, self: Instance,
                          args: seq[NodeValue]): NodeValue {.nimcall.} =
  ## Verify the JWT with secret and algorithm
  ## token verifySecret: secret algorithm: algorithm

  if not self.isNimProxy or self.nimValue == nil:
    return falseValue

  if args.len < 2:
    return falseValue

  let dataPtr = cast[ptr JWTTokenData](self.nimValue)
  let secret = args[0].toString()
  let algorithm = args[1].toString()

  try:
    let alg = getAlgorithm(algorithm)
    let verified = dataPtr.token.verify(secret, alg)
    if verified:
      return trueValue
    else:
      return falseValue
  except:
    return falseValue

proc jwtTokenIsExpiredImpl*(interp: var Interpreter, self: Instance,
                           args: seq[NodeValue]): NodeValue {.nimcall.} =
  ## Check if the JWT is expired
  ## token isExpired

  if not self.isNimProxy or self.nimValue == nil:
    return falseValue

  let dataPtr = cast[ptr JWTTokenData](self.nimValue)

  try:
    dataPtr.token.verifyTimeClaims()
    return falseValue
  except InvalidToken:
    return trueValue
  except:
    return trueValue

proc jwtTokenToStringImpl*(interp: var Interpreter, self: Instance,
                          args: seq[NodeValue]): NodeValue {.nimcall.} =
  ## Convert JWT to string
  ## token toString

  if not self.isNimProxy or self.nimValue == nil:
    return nilValue()

  let dataPtr = cast[ptr JWTTokenData](self.nimValue)

  return dataPtr.tokenString.toValue()
