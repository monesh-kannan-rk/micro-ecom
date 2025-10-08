import { Request, Response, NextFunction } from "express"
import { checkOtpRestriction, sendOtp, trackOtpRequest, validateRegisterationData } from "../utils/auth.helper"
import prisma from "../../../../packages/libs/prisma"
import { validationError } from "../../../../packages/error-handler"

// Register a user

export const userRegisteration = async(req: Request, res: Response, next: NextFunction) => {
    validateRegisterationData(req.body, "user")
    const {name, email} = req.body

    const existingUser = await prisma.users.findUnique({where: email})
    if(existingUser){
        return next(new validationError("User already exists with this email!"))
    }

    await checkOtpRestriction(email, next)
    await trackOtpRequest(email, next)
    await sendOtp(email, name, "user-activation-mail")
    res.status(200).json({
        message: "OTP sent to email. Please Verify your account"
    })
}