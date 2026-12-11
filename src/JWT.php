<?php

/**
 * This file is part of jwt-auth.
 *
 * (c) Sean Tymon <tymon148@gmail.com>
 * (c) Agung Sugiarto <me.agungsugiarto@gmail.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Fluent\JWTAuth;

use BadMethodCallException;
use CodeIgniter\Http\Request;
use Fluent\JWTAuth\Blacklist;
use Fluent\JWTAuth\Contracts\JWTSubjectInterface;
use Fluent\JWTAuth\Exceptions\JWTException;
use Fluent\JWTAuth\Factory;
use Fluent\JWTAuth\Http\Parser\HttpParser;
use Fluent\JWTAuth\Manager;
use Fluent\JWTAuth\Payload;
use Fluent\JWTAuth\Support\CustomClaimsTrait;
use Fluent\JWTAuth\Token;

use function array_merge;
use function call_user_func_array;
use function get_class;
use function hash_equals;
use function is_object;
use function is_string;
use function method_exists;
use function sha1;

class JWT
{
    use CustomClaimsTrait;

    /**
     * The authentication manager.
     *
     * @var Manager
     */
    protected $manager;

    /**
     * The HTTP parser.
     *
     * @var HttpParser
     */
    protected $parser;

    /**
     * The token.
     *
     * @var Token|null
     */
    protected $token;

    /**
     * Lock the subject.
     *
     * @var bool
     */
    protected $lockSubject = true;

    /**
     * @return void
     */
    public function __construct(Manager $manager, HttpParser $parser)
    {
        $this->manager = $manager;
        $this->parser  = $parser;
    }

    /**
     * Generate a token for a given subject.
     *
     * @param JWTSubjectInterface $subject
     * @return string
     */
    public function fromSubject($subject)
    {
        $payload = $this->makePayload($subject);

        return $this->manager->encode($payload)->get();
    }

    /**
     * Alias to generate a token for a given user.
     *
     * @param JWTSubjectInterface $user
     * @return string
     */
    public function fromUser($user)
    {
        return $this->fromSubject($user);
    }

    /**
     * Refresh an expired token.
     *
     * When the subject is locked, a token without a `prv` claim (e.g. one issued
     * or refreshed by an older version) cannot be refreshed: the new token would
     * be rejected anyway, so the user has to log in again.
     *
     * @param  bool  $forceForever
     * @param  bool  $resetClaims
     * @throws JWTException
     * @return string
     */
    public function refresh($forceForever = false, $resetClaims = false)
    {
        $this->requireToken();

        if ($this->lockSubject && ! isset($this->customClaims['prv'])) {
            // Decode in the refresh flow, so an expired (but still refreshable) token is accepted.
            $payload = $this->manager->setRefreshFlow()->decode($this->token);

            if ($payload->get('prv') === null) {
                throw new JWTException('The token is not locked to a subject model and cannot be refreshed');
            }
        }

        return $this->manager->customClaims($this->getCustomClaims())
            ->refresh($this->token, $forceForever, $resetClaims)
            ->get();
    }

    /**
     * Invalidate a token (add it to the blacklist).
     *
     * @param  bool  $forceForever
     * @return $this
     */
    public function invalidate($forceForever = false)
    {
        $this->requireToken();

        $this->manager->invalidate($this->token, $forceForever);

        return $this;
    }

    /**
     * Alias to get the payload, and as a result checks that
     * the token is valid i.e. not expired or blacklisted.
     *
     * @throws JWTException
     * @return Payload
     */
    public function checkOrFail()
    {
        return $this->getPayload();
    }

    /**
     * Check that the token is valid.
     *
     * @param  bool  $getPayload
     * @return Payload|bool
     */
    public function check($getPayload = false)
    {
        try {
            $payload = $this->checkOrFail();
        } catch (JWTException $e) {
            return false;
        }

        return $getPayload ? $payload : true;
    }

    /**
     * Get the token.
     *
     * @return Token|null
     */
    public function getToken()
    {
        if ($this->token === null) {
            try {
                $this->parseToken();
            } catch (JWTException $e) {
                $this->token = null;
            }
        }

        return $this->token;
    }

    /**
     * Parse the token from the request.
     *
     * @throws JWTException
     * @return $this
     */
    public function parseToken()
    {
        if (! $token = $this->parser->parseToken()) {
            throw new JWTException('The token could not be parsed from the request');
        }

        return $this->setToken($token);
    }

    /**
     * Get the raw Payload instance.
     *
     * @return Payload
     */
    public function getPayload()
    {
        $this->requireToken();

        return $this->manager->decode($this->token);
    }

    /**
     * Alias for getPayload().
     *
     * @return Payload
     */
    public function payload()
    {
        return $this->getPayload();
    }

    /**
     * Convenience method to get a claim value.
     *
     * @param  string  $claim
     * @return mixed
     */
    public function getClaim($claim)
    {
        return $this->payload()->get($claim);
    }

    /**
     * Create a Payload instance.
     *
     * @param JWTSubjectInterface $subject
     * @return Payload
     */
    public function makePayload($subject)
    {
        return $this->factory()->customClaims($this->getClaimsArray($subject))->make();
    }

    /**
     * Build the claims array and return it.
     *
     * @param JWTSubjectInterface $subject
     * @return array
     */
    protected function getClaimsArray($subject)
    {
        return array_merge(
            $this->getClaimsForSubject($subject),
            $subject->getJWTCustomClaims(), // custom claims from JWTSubjectInterface method
            $this->customClaims // custom claims from inline setter
        );
    }

    /**
     * Get the claims associated with a given subject.
     *
     * @param JWTSubjectInterface $subject
     * @return array
     */
    protected function getClaimsForSubject($subject)
    {
        return array_merge([
            'sub' => $subject->getJWTIdentifier(),
        ], $this->lockSubject ? ['prv' => $this->hashSubjectModel($subject)] : []);
    }

    /**
     * Hash the subject model and return it.
     *
     * @param  string|object  $model
     * @return string
     */
    protected function hashSubjectModel($model)
    {
        return sha1(is_object($model) ? get_class($model) : $model);
    }

    /**
     * Check if the subject model matches the one saved in the token.
     *
     * When the subject is locked, the token must carry a `prv` claim issued
     * for the given model; a token without one is rejected.
     *
     * @param  string|object  $model
     * @param  Payload|null  $payload An already-decoded payload of the current token; decoded again when omitted
     * @return bool
     */
    public function checkSubjectModel($model, ?Payload $payload = null)
    {
        if (! $this->lockSubject) {
            return true;
        }

        // Only an object or a class name can be matched against the token's `prv`;
        // anything else (e.g. an array row from a model with returnType 'array') fails.
        if (! is_object($model) && ! is_string($model)) {
            return false;
        }

        $prv = ($payload ?? $this->payload())->get('prv');

        return is_string($prv) && hash_equals($this->hashSubjectModel($model), $prv);
    }

    /**
     * Set the token.
     *
     * @param Token|string $token
     * @return $this
     */
    public function setToken($token)
    {
        $this->token = $token instanceof Token ? $token : new Token($token);

        return $this;
    }

    /**
     * Unset the current token.
     *
     * @return $this
     */
    public function unsetToken()
    {
        $this->token = null;

        return $this;
    }

    /**
     * Ensure that a token is available.
     *
     * @throws JWTException
     * @return void
     */
    protected function requireToken()
    {
        if (! $this->token) {
            throw new JWTException('A token is required');
        }
    }

    /**
     * Set the request instance.
     *
     * @return $this
     */
    public function setRequest(Request $request)
    {
        $this->parser->setRequest($request);

        return $this;
    }

    /**
     * Set whether the subject should be "locked".
     *
     * @param  bool  $lock
     * @return $this
     */
    public function lockSubject($lock)
    {
        $this->lockSubject = $lock;

        return $this;
    }

    /**
     * Get the Manager instance.
     *
     * @return Manager
     */
    public function manager()
    {
        return $this->manager;
    }

    /**
     * Get the Parser instance.
     *
     * @return HttpParser
     */
    public function parser()
    {
        return $this->parser;
    }

    /**
     * Get the Payload Factory.
     *
     * @return Factory
     */
    public function factory()
    {
        return $this->manager->getPayloadFactory();
    }

    /**
     * Get the Blacklist.
     *
     * @return Blacklist
     */
    public function blacklist()
    {
        return $this->manager->getBlacklist();
    }

    /**
     * Magically call the JWT Manager.
     *
     * @param  string  $method
     * @param  array  $parameters
     * @throws BadMethodCallException
     * @return mixed
     */
    public function __call($method, $parameters)
    {
        if (method_exists($this->manager, $method)) {
            return call_user_func_array([$this->manager, $method], $parameters);
        }

        throw new BadMethodCallException("Method [$method] does not exist.");
    }
}
