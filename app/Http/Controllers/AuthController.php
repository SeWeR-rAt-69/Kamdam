<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Str;
use App\Models\User;
use App\Models\Token;
use Carbon\Carbon;

class AuthController extends Controller
{
    public function login(Request $request)
    {
        $request->validate([
            'email'    => 'required|email',
            'password' => 'required'
        ]);

        $user = User::where('email', $request->email)->first();

        if (!$user || !Hash::check($request->password, $user->password)) {
            return response()->json(['error' => 'Credenciais inválidas'], 401);
        }

        $accessToken = Str::random(60);
        $refreshToken = Str::random(60);

        Token::create([
            'user_id'                 => $user->id,
            'access_token'           => hash('sha256', $accessToken),
            'refresh_token'          => hash('sha256', $refreshToken),
            'access_token_expires_at' => now()->addHour(),
            'refresh_token_expires_at' => now()->addDays(14),
        ]);

        return response()->json([
            'access_token'  => $accessToken,
            'refresh_token' => $refreshToken,
            'expires_in'    => 3600, // 1 hora
        ]);
    }

    public function refresh(Request $request)
    {
        $request->validate([
            'refresh_token' => 'required',
        ]);

        $hashed = hash('sha256', $request->refresh_token);

        $token = Token::where('refresh_token', $hashed)
                      ->where('refresh_token_expires_at', '>', now())
                      ->first();

        if (!$token) {
            return response()->json(['error' => 'Refresh token inválido ou expirado'], 401);
        }

        
        $token->delete();

        
        $accessToken = Str::random(60);
        $refreshToken = Str::random(60);

        Token::create([
            'user_id'                 => $token->user_id,
            'access_token'           => hash('sha256', $accessToken),
            'refresh_token'          => hash('sha256', $refreshToken),
            'access_token_expires_at' => now()->addHour(),
            'refresh_token_expires_at' => now()->addDays(14),
        ]);

        return response()->json([
            'access_token'  => $accessToken,
            'refresh_token' => $refreshToken,
            'expires_in'    => 3600,
        ]);
    }

    public function logout(Request $request)
    {
        $header = $request->header('Authorization');

        if (!$header || !str_starts_with($header, 'Bearer ')) {
            return response()->json(['error' => 'Token não fornecido'], 401);
        }

        $accessToken = substr($header, 7);
        $hashed = hash('sha256', $accessToken);

        Token::where('access_token', $hashed)->delete();

        return response()->json(['message' => 'Logout efetuado com sucesso']);
    }
}