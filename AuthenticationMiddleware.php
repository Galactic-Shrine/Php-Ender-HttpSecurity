<?php

declare(strict_types=1);

namespace GalacticShrine\Ender\Bridge\HttpSecurity;

use GalacticShrine\Ender\Authentication\Session\SessionAuthenticator;
use GalacticShrine\Ender\Authentication\Token\BearerTokenAuthenticator;
use GalacticShrine\Ender\HttpFoundation\Request;
use GalacticShrine\Ender\HttpFoundation\Response;
use GalacticShrine\Ender\HttpKernel\MiddlewareInterface;
use GalacticShrine\Ender\HttpKernel\RequestHandlerInterface;
use GalacticShrine\Ender\Security\Principal;
use GalacticShrine\Ender\Session\Session;
use GalacticShrine\Translation\Contracts\TranslatableMessage;
use GalacticShrine\Translation\Contracts\TranslatorInterface;

/** Invalid Authorization headers fail closed, never fall back to a session. */
final readonly class AuthenticationMiddleware implements MiddlewareInterface
{
    public function __construct(
        private ?BearerTokenAuthenticator $Bearer = null,
        private ?SessionAuthenticator $SessionAuth = null,
        private bool $Required = true,
        private ?TranslatorInterface $Translator = null,
        private string $Locale = 'en',
    ) {}

    public function Process(Request $Request, RequestHandlerInterface $Handler): Response
    {
        $AuthHeader = $Request->Header('authorization');
        $Principal = null;
        if ($AuthHeader !== null) {
            if (preg_match('/\ABearer ([A-Za-z0-9._~+\/-]{1,4096})\z/iD', trim($AuthHeader), $Matches) !== 1) {
                return $this->Unauthorized();
            }
            $Principal = $this->Bearer?->Authenticate($Matches[1]);
            if ($Principal === null) { return $this->Unauthorized(); }
        } else {
            $Session = $Request->Attribute(Session::class);
            if ($Session instanceof Session) {
                $Principal = $this->SessionAuth?->Current($Session);
            }
        }
        if ($Principal === null && $this->Required) { return $this->Unauthorized(); }
        if ($Principal !== null) { $Request = $Request->WithAttribute(Principal::class, $Principal); }
        return $Handler->Handle($Request);
    }

    private function Unauthorized(): Response
    {
        $Text = (new TranslatableMessage('ender.security.unauthorized', [], 'Authentication required.', 'security'))
            ->Render($this->Translator, $this->Locale);
        return new Response($Text, 401, [
            'content-type' => 'text/plain; charset=UTF-8',
            'www-authenticate' => 'Bearer realm="Ender"',
            'cache-control' => 'no-store',
        ]);
    }
}
