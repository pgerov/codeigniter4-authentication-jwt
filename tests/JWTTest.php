<?php

/*
 * This file is part of jwt-auth.
 *
 * (c) Sean Tymon <tymon148@gmail.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Fluent\JWTAuth\Test;

use Fluent\JWTAuth\Exceptions\JWTException;
use Fluent\JWTAuth\Http\Parser\HttpParser;
use Fluent\JWTAuth\JWT;
use Fluent\JWTAuth\Manager;
use Fluent\JWTAuth\Payload;
use Fluent\JWTAuth\Test\Stubs\LaravelUserStub;
use Fluent\JWTAuth\Test\Stubs\UserStub;
use Fluent\JWTAuth\Token;
use Mockery;

class JWTTest extends AbstractTestCase
{
    /**
     * @var \Fluent\JWTAuth\Manager|\Mockery\MockInterface
     */
    protected $manager;

    /**
     * @var \Fluent\JWTAuth\JWT
     */
    protected $jwt;

    public function setUp(): void
    {
        parent::setUp();

        $this->manager = Mockery::mock(Manager::class);
        $this->jwt = new JWT($this->manager, Mockery::mock(HttpParser::class));
        $this->jwt->setToken('foo.bar.baz');
    }

    /** @test */
    public function it_should_pass_the_subject_model_check_if_prv_matches()
    {
        $this->expectPrvClaim(sha1(LaravelUserStub::class));

        $this->assertTrue($this->jwt->checkSubjectModel(new LaravelUserStub));
        $this->assertTrue($this->jwt->checkSubjectModel(LaravelUserStub::class));
    }

    /** @test */
    public function it_should_fail_the_subject_model_check_if_prv_does_not_match()
    {
        $this->expectPrvClaim(sha1(UserStub::class));

        $this->assertFalse($this->jwt->checkSubjectModel(new LaravelUserStub));
    }

    /** @test */
    public function it_should_fail_the_subject_model_check_if_prv_is_missing_and_the_subject_is_locked()
    {
        $this->expectPrvClaim(null);

        $this->assertFalse($this->jwt->checkSubjectModel(new LaravelUserStub));
    }

    /** @test */
    public function it_should_fail_the_subject_model_check_for_a_model_that_is_not_an_object_or_class_name()
    {
        $this->expectPrvClaim(sha1(LaravelUserStub::class));

        $this->assertFalse($this->jwt->checkSubjectModel(['id' => 1]));
        $this->assertFalse($this->jwt->checkSubjectModel(null));
    }

    /** @test */
    public function it_should_use_the_given_payload_instead_of_decoding_the_token_again()
    {
        $payload = Mockery::mock(Payload::class);
        $payload->shouldReceive('get')->once()->with('prv')->andReturn(sha1(LaravelUserStub::class));

        $this->manager->shouldReceive('decode')->never();

        $this->assertTrue($this->jwt->checkSubjectModel(new LaravelUserStub, $payload));
    }

    /** @test */
    public function it_should_pass_the_subject_model_check_without_reading_the_payload_if_the_subject_is_not_locked()
    {
        $this->manager->shouldReceive('decode')->never();

        $this->jwt->lockSubject(false);

        $this->assertTrue($this->jwt->checkSubjectModel(new LaravelUserStub));
    }

    /** @test */
    public function it_should_refresh_a_token_that_has_a_prv_claim()
    {
        $this->expectPrvClaim(sha1(LaravelUserStub::class));
        $this->manager->shouldReceive('setRefreshFlow')->once()->andReturn($this->manager);
        $this->manager->shouldReceive('customClaims')->once()->with([])->andReturn($this->manager);
        $this->manager->shouldReceive('refresh')->once()->andReturn(new Token('baz.bar.foo'));

        $this->assertSame('baz.bar.foo', $this->jwt->refresh());
    }

    /** @test */
    public function it_should_not_refresh_a_token_without_a_prv_claim_if_the_subject_is_locked()
    {
        $this->expectException(JWTException::class);
        $this->expectExceptionMessage('The token is not locked to a subject model and cannot be refreshed');

        $this->expectPrvClaim(null);
        $this->manager->shouldReceive('setRefreshFlow')->once()->andReturn($this->manager);
        $this->manager->shouldReceive('refresh')->never();

        $this->jwt->refresh();
    }

    /** @test */
    public function it_should_refresh_a_token_without_a_prv_claim_if_a_custom_prv_claim_is_given()
    {
        $this->manager->shouldReceive('decode')->never();
        $this->manager->shouldReceive('customClaims')->once()->with(['prv' => 'foo-hash'])->andReturn($this->manager);
        $this->manager->shouldReceive('refresh')->once()->andReturn(new Token('baz.bar.foo'));

        $this->assertSame('baz.bar.foo', $this->jwt->claims(['prv' => 'foo-hash'])->refresh());
    }

    /** @test */
    public function it_should_refresh_a_token_without_checking_the_prv_claim_if_the_subject_is_not_locked()
    {
        $this->manager->shouldReceive('decode')->never();
        $this->manager->shouldReceive('customClaims')->once()->with([])->andReturn($this->manager);
        $this->manager->shouldReceive('refresh')->once()->andReturn(new Token('baz.bar.foo'));

        $this->assertSame('baz.bar.foo', $this->jwt->lockSubject(false)->refresh());
    }

    /**
     * Make the decoded token payload return the given `prv` claim.
     *
     * @param mixed $prv
     */
    protected function expectPrvClaim($prv): void
    {
        $payload = Mockery::mock(Payload::class);
        $payload->shouldReceive('get')->with('prv')->andReturn($prv);

        $this->manager->shouldReceive('decode')->andReturn($payload);
    }
}
